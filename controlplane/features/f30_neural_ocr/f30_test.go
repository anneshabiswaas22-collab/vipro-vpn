package f30_neural_ocr

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
)

type testEnv struct {
	dbPath     string
	db         *bolt.DB
	guard      *auth.Guard
	svc        *Service
	mux        *http.ServeMux
	signingKey []byte
}

func newTestEnv(t *testing.T, providerURL string, limiter *ratelimit.Limiter) *testEnv {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "f30_test.db")
	db, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("open bbolt: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	secret := []byte("f30-test-session-secret-0123456789")
	signingKey := []byte("f30-test-hmac-signing-key-9876543210")
	guard, err := auth.NewGuard(db, secret)
	if err != nil {
		t.Fatalf("new auth guard: %v", err)
	}

	svc, err := NewService(Config{
		DB:                   db,
		Guard:                guard,
		Limiter:              limiter,
		SigningKey:           signingKey,
		ProviderURL:          providerURL,
		AllowLoopbackForTest: true,
	})
	if err != nil {
		t.Fatalf("new service: %v", err)
	}

	mux := http.NewServeMux()
	svc.RegisterRoutes(mux)

	return &testEnv{
		dbPath:     dbPath,
		db:         db,
		guard:      guard,
		svc:        svc,
		mux:        mux,
		signingKey: signingKey,
	}
}

func (e *testEnv) issueToken(t *testing.T, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := e.guard.IssueSessionToken(auth.Principal{
		TenantID: tenantID,
		ActorID:  actorID,
		Roles:    roles,
	}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doJSON(mux *http.ServeMux, method, path, token, idemKey string, body any, extraHeaders map[string]string) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if idemKey != "" {
		req.Header.Set("Idempotency-Key", idemKey)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	return rr
}

func TestAuthAndSpoofedHeaderRejection(t *testing.T) {
	env := newTestEnv(t, "", nil)
	payload := IngestRequest{
		Filename:      "invoice.pdf",
		MimeType:      "application/pdf",
		ContentBase64: base64.StdEncoding.EncodeToString([]byte("invoice sample")),
	}

	// 401 when missing token.
	rr := doJSON(env.mux, http.MethodPost, CanonicalRoute, "", "", payload, nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d: %s", rr.Code, rr.Body.String())
	}
	if rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", rr.Header().Get("Cache-Control"))
	}

	// 403 when viewer role attempts write.
	viewerTok := env.issueToken(t, "tenant-alpha", "user-viewer", "viewer")
	rr = doJSON(env.mux, http.MethodPost, CanonicalRoute, viewerTok, "", payload, nil)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d: %s", rr.Code, rr.Body.String())
	}

	// Spoofed identity headers must be rejected fail-closed with 401.
	opTok := env.issueToken(t, "tenant-alpha", "user-op", "operator")
	rrSpoof := doJSON(env.mux, http.MethodPost, AliasRoute, opTok, "", payload, map[string]string{
		"X-Tenant-Id": "tenant-spoofed",
		"X-Actor-Id":  "actor-spoofed",
	})
	if rrSpoof.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed identity headers, got %d: %s", rrSpoof.Code, rrSpoof.Body.String())
	}
	rr = doJSON(env.mux, http.MethodPost, AliasRoute, opTok, "", payload, nil)
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201 for operator POST, got %d: %s", rr.Code, rr.Body.String())
	}
	var job OCRJob
	if err := json.Unmarshal(rr.Body.Bytes(), &job); err != nil {
		t.Fatalf("decode job: %v", err)
	}
	if job.TenantID != "tenant-alpha" || job.ActorID != "user-op" {
		t.Fatalf("spoofed header leaked into job: tenant=%q actor=%q", job.TenantID, job.ActorID)
	}
	if !crypto.VerifyHMACSHA256(env.signingKey, []byte(job.AuditChecksum), job.HMACSignature) {
		t.Fatalf("expected valid HMAC audit signature")
	}
}

func TestTierRoutingMarkdownAndValidation(t *testing.T) {
	cases := []struct {
		conf float64
		want string
	}{
		{0.92, TierTesseract},
		{0.85, TierTesseract},
		{0.78, TierSurya},
		{0.61, TierPaddle},
		{0.42, TierMiniCPM},
	}
	for _, tc := range cases {
		if got := SelectEngineTier(tc.conf); got != tc.want {
			t.Errorf("SelectEngineTier(%v) = %q, want %q", tc.conf, got, tc.want)
		}
	}

	env := newTestEnv(t, "", nil)
	tok := env.issueToken(t, "tenant-a", "actor-1", "operator")

	// Reject unsupported MIME type.
	badMIME := IngestRequest{
		Filename:      "script.exe",
		MimeType:      "application/octet-stream",
		ContentBase64: base64.StdEncoding.EncodeToString([]byte("data")),
	}
	rr := doJSON(env.mux, http.MethodPost, CanonicalRoute, tok, "", badMIME, nil)
	if rr.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for bad mime, got %d", rr.Code)
	}

	// Deterministic Markdown table extraction and normalized bounding boxes.
	tableText := "Item\tQty\tPrice\nWidget\t2\t10.00\nGadget\t1\t25.50"
	lowConf := 0.62
	req := IngestRequest{
		Filename:            "receipt.png",
		MimeType:            "image/png",
		ContentBase64:       base64.StdEncoding.EncodeToString([]byte(tableText)),
		EstimatedConfidence: &lowConf,
		TextHint:            tableText,
	}
	rr = doJSON(env.mux, http.MethodPost, CanonicalRoute, tok, "", req, nil)
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rr.Code, rr.Body.String())
	}
	var job OCRJob
	if err := json.Unmarshal(rr.Body.Bytes(), &job); err != nil {
		t.Fatalf("decode job: %v", err)
	}
	if job.EngineTier != TierPaddle {
		t.Fatalf("expected tier %q, got %q", TierPaddle, job.EngineTier)
	}
	if !strings.Contains(job.MarkdownTables, "| Item | Qty | Price |") || !strings.Contains(job.MarkdownTables, "| --- | --- | --- |") {
		t.Fatalf("unexpected markdown table output:\n%s", job.MarkdownTables)
	}
	if len(job.BoundingBoxes) == 0 {
		t.Fatalf("expected normalized bounding boxes")
	}
	for _, b := range job.BoundingBoxes {
		if b.X < 0 || b.X > 1 || b.Y < 0 || b.Y > 1 || b.Width < 0 || b.Width > 1 || b.Height < 0 || b.Height > 1 {
			t.Fatalf("bounding box out of normalized bounds: %+v", b)
		}
	}
}

func TestCRUDIdempotencyOptimisticLockAndSoftDelete(t *testing.T) {
	env := newTestEnv(t, "", nil)
	tok := env.issueToken(t, "tenant-crud", "op-1", "operator")

	req := IngestRequest{
		Filename:      "contract.pdf",
		MimeType:      "application/pdf",
		ContentBase64: base64.StdEncoding.EncodeToString([]byte("contract body v1")),
		TextHint:      "Clause 1 payment terms",
	}

	// Create with Idempotency-Key.
	rr1 := doJSON(env.mux, http.MethodPost, CanonicalRoute, tok, "idem-001", req, nil)
	if rr1.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rr1.Code, rr1.Body.String())
	}
	var created OCRJob
	if err := json.Unmarshal(rr1.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created: %v", err)
	}

	// Replay with identical key and payload.
	rr2 := doJSON(env.mux, http.MethodPost, CanonicalRoute, tok, "idem-001", req, nil)
	if rr2.Code != http.StatusCreated {
		t.Fatalf("expected replay 201, got %d", rr2.Code)
	}
	if rr2.Header().Get("Idempotency-Replayed") != "true" {
		t.Fatalf("expected Idempotency-Replayed: true")
	}

	// Mismatch with same key and different payload -> 409.
	reqDiff := req
	reqDiff.Filename = "different.pdf"
	rr3 := doJSON(env.mux, http.MethodPost, CanonicalRoute, tok, "idem-001", reqDiff, nil)
	if rr3.Code != http.StatusConflict {
		t.Fatalf("expected 409 idempotency mismatch, got %d: %s", rr3.Code, rr3.Body.String())
	}

	// GET by id and GET list.
	getRR := doJSON(env.mux, http.MethodGet, CanonicalRoute+"/"+created.ID, tok, "", nil, nil)
	if getRR.Code != http.StatusOK {
		t.Fatalf("expected 200 GET, got %d", getRR.Code)
	}
	listRR := doJSON(env.mux, http.MethodGet, CanonicalRoute, tok, "", nil, nil)
	if listRR.Code != http.StatusOK {
		t.Fatalf("expected 200 LIST, got %d", listRR.Code)
	}

	// PATCH re-route with matching version succeeds and bumps version to 2.
	patchRR := doJSON(env.mux, http.MethodPatch, CanonicalRoute+"/"+created.ID, tok, "", PatchRequest{
		Version:    1,
		EngineTier: TierMiniCPM,
	}, nil)
	if patchRR.Code != http.StatusOK {
		t.Fatalf("expected 200 PATCH, got %d: %s", patchRR.Code, patchRR.Body.String())
	}
	var patched OCRJob
	if err := json.Unmarshal(patchRR.Body.Bytes(), &patched); err != nil {
		t.Fatalf("decode patched: %v", err)
	}
	if patched.Version != 2 || patched.EngineTier != TierMiniCPM {
		t.Fatalf("unexpected patched job: version=%d tier=%q", patched.Version, patched.EngineTier)
	}

	// PATCH with stale version -> 409.
	staleRR := doJSON(env.mux, http.MethodPatch, CanonicalRoute+"/"+created.ID, tok, "", PatchRequest{
		Version:    1,
		EngineTier: TierSurya,
	}, nil)
	if staleRR.Code != http.StatusConflict {
		t.Fatalf("expected 409 optimistic lock conflict, got %d", staleRR.Code)
	}

	// DELETE soft-delete -> non-resurrection.
	delRR := doJSON(env.mux, http.MethodDelete, CanonicalRoute+"/"+created.ID, tok, "", nil, nil)
	if delRR.Code != http.StatusOK {
		t.Fatalf("expected 200 DELETE, got %d", delRR.Code)
	}
	if doJSON(env.mux, http.MethodGet, CanonicalRoute+"/"+created.ID, tok, "", nil, nil).Code != http.StatusNotFound {
		t.Fatalf("expected 404 after soft delete on GET")
	}
	if doJSON(env.mux, http.MethodPatch, CanonicalRoute+"/"+created.ID, tok, "", PatchRequest{Version: 3, EngineTier: TierSurya}, nil).Code != http.StatusNotFound {
		t.Fatalf("expected 404 after soft delete on PATCH")
	}
	if doJSON(env.mux, http.MethodDelete, CanonicalRoute+"/"+created.ID, tok, "", nil, nil).Code != http.StatusNotFound {
		t.Fatalf("expected 404 after soft delete on second DELETE")
	}
}

func TestTenantIsolationRateLimitFallbackAndRestartPersistence(t *testing.T) {
	// OWN-02 unavailable server triggers degraded fallback.
	downSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer downSrv.Close()

	env := newTestEnv(t, downSrv.URL, ratelimit.NewLimiter(1, 2))
	tokA := env.issueToken(t, "tenant-a", "actor-a", "operator")
	tokB := env.issueToken(t, "tenant-b", "actor-b", "operator")

	req := IngestRequest{
		Filename:      "scan.webp",
		MimeType:      "image/webp",
		ContentBase64: base64.StdEncoding.EncodeToString([]byte("webp-ocr-payload")),
		TextHint:      "Total amount due 42",
	}

	rr := doJSON(env.mux, http.MethodPost, CanonicalRoute, tokA, "", req, nil)
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201 degraded fallback, got %d: %s", rr.Code, rr.Body.String())
	}
	var job OCRJob
	if err := json.Unmarshal(rr.Body.Bytes(), &job); err != nil {
		t.Fatalf("decode job: %v", err)
	}
	if !job.DegradedFallbackUsed || job.ErrorCode != ErrCodeProviderUnavailable || job.Status != StatusDegraded {
		t.Fatalf("expected degraded OWN-02 fallback, got fallback=%v code=%q status=%q", job.DegradedFallbackUsed, job.ErrorCode, job.Status)
	}

	// Cross-tenant IDOR isolation: tenant B cannot read/update/delete tenant A's job.
	if doJSON(env.mux, http.MethodGet, CanonicalRoute+"/"+job.ID, tokB, "", nil, nil).Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET")
	}
	if doJSON(env.mux, http.MethodPatch, CanonicalRoute+"/"+job.ID, tokB, "", PatchRequest{Version: 1, EngineTier: TierSurya}, nil).Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant PATCH")
	}
	if doJSON(env.mux, http.MethodDelete, CanonicalRoute+"/"+job.ID, tokB, "", nil, nil).Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant DELETE")
	}

	// Exhaust tenant A rate limit -> 429 with Retry-After.
	_ = doJSON(env.mux, http.MethodPost, CanonicalRoute, tokA, "", req, nil)
	rlRR := doJSON(env.mux, http.MethodPost, CanonicalRoute, tokA, "", req, nil)
	if rlRR.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 rate limit, got %d", rlRR.Code)
	}
	if rlRR.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429")
	}

	// Verify bbolt restart persistence by closing and reopening DB at same path.
	dbPath := env.dbPath
	if err := env.db.Close(); err != nil {
		t.Fatalf("close db: %v", err)
	}
	reopenedDB, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("reopen db: %v", err)
	}
	defer func() { _ = reopenedDB.Close() }()

	reopenedGuard, err := auth.NewGuard(reopenedDB, []byte("f30-test-session-secret-0123456789"))
	if err != nil {
		t.Fatalf("reopen guard: %v", err)
	}
	reopenedSvc, err := NewService(Config{
		DB:         reopenedDB,
		Guard:      reopenedGuard,
		SigningKey: env.signingKey,
	})
	if err != nil {
		t.Fatalf("reopen service: %v", err)
	}
	reopenedMux := http.NewServeMux()
	reopenedSvc.RegisterRoutes(reopenedMux)

	tokA2, err := reopenedGuard.IssueSessionToken(auth.Principal{
		TenantID: "tenant-a",
		ActorID:  "actor-a",
		Roles:    []string{"viewer"},
	}, time.Hour)
	if err != nil {
		t.Fatalf("reissue token: %v", err)
	}
	persistRR := doJSON(reopenedMux, http.MethodGet, CanonicalRoute+"/"+job.ID, tokA2, "", nil, nil)
	if persistRR.Code != http.StatusOK {
		t.Fatalf("expected 200 after bbolt restart, got %d: %s", persistRR.Code, persistRR.Body.String())
	}
}
