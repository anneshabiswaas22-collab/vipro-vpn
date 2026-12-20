package f38_standalone_web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"go.etcd.io/bbolt"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
)

func newTestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
	t.Helper()
	db, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("open bbolt: %v", err)
	}
	secret := []byte("0123456789abcdef0123456789abcdef")
	hmacKey := []byte("fedcba9876543210fedcba9876543210")

	guard, err := auth.NewGuard(db, secret)
	if err != nil {
		_ = db.Close()
		t.Fatalf("new guard: %v", err)
	}
	svc, err := NewService(Config{
		DB:                   db,
		Guard:                guard,
		HMACKey:              hmacKey,
		Limiter:              limiter,
		AllowLoopbackForTest: true,
	})
	if err != nil {
		_ = db.Close()
		t.Fatalf("new service: %v", err)
	}
	mux := http.NewServeMux()
	svc.RegisterRoutes(mux)
	return svc, mux, guard, db
}

func issueToken(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{
		TenantID: tenantID,
		ActorID:  actorID,
		Roles:    roles,
	}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doJSONReq(mux *http.ServeMux, method, path, token string, body []byte, extraHeaders map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	return rr
}

func TestF38AuthRBACAndSpoofedHeaderFailClosed(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "f38_auth.db")
	_, mux, guard, db := newTestEnv(t, dbPath, nil)
	defer db.Close()

	payload := []byte(`{"active_route":"/overview"}`)

	// Missing Authorization -> 401
	rr := doJSONReq(mux, http.MethodPost, CanonicalRoute, "", payload, nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d: %s", rr.Code, rr.Body.String())
	}

	// Invalid Bearer token -> 401
	rr = doJSONReq(mux, http.MethodGet, CanonicalRoute, "invalid.token.value", nil, nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with invalid token, got %d", rr.Code)
	}

	// Viewer role attempting POST / PATCH / DELETE -> 403
	viewerTok := issueToken(t, guard, "tenant-a", "actor-viewer", "viewer")
	for _, tc := range []struct {
		method string
		path   string
		body   []byte
	}{
		{http.MethodPost, CanonicalRoute, payload},
		{http.MethodPatch, CanonicalRoute + "/sess-1", []byte(`{"version":1,"active_route":"/fleet"}`)},
		{http.MethodDelete, CanonicalRoute + "/sess-1", nil},
	} {
		rr = doJSONReq(mux, tc.method, tc.path, viewerTok, tc.body, nil)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for viewer %s, got %d: %s", tc.method, rr.Code, rr.Body.String())
		}
	}

	// Valid Bearer token with spoofed X-Tenant-Id / X-Actor-Id -> 401
	adminTok := issueToken(t, guard, "tenant-a", "actor-admin", "admin")
	rr = doJSONReq(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{
		"X-Tenant-Id": "tenant-evil",
	})
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Tenant-Id, got %d: %s", rr.Code, rr.Body.String())
	}
	rr = doJSONReq(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{
		"X-Actor-Id": "actor-evil",
	})
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Actor-Id, got %d: %s", rr.Code, rr.Body.String())
	}
}

func TestF38CRUDEncryptionSnapshotIdempotencyAndOptimisticLock(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "f38_crud.db")
	svc, mux, guard, db := newTestEnv(t, dbPath, nil)
	defer db.Close()

	tok := issueToken(t, guard, "tenant-a", "actor-ops", "operator")

	// Unsupported route -> 400
	rr := doJSONReq(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"active_route":"/admin-secret"}`), nil)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid route, got %d: %s", rr.Code, rr.Body.String())
	}

	// POST create workspace session with initial AES-256-GCM encrypted API/MCP key and Idempotency-Key -> 201
	rawSecret := "vipro_mcp_secret_value_12345"
	createBody := []byte(`{
		"id":"ws-01",
		"active_route":"/overview",
		"preferences":{"theme":"dark","default_route":"/fleet","timezone":"UTC","compact_mode":true,"locale":"en-US"},
		"api_keys":[{"id":"k-01","name":"Primary MCP","kind":"mcp","secret":"` + rawSecret + `"}]
	}`)
	rr = doJSONReq(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{
		"Idempotency-Key": "idem-f38-001",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201 on create, got %d: %s", rr.Code, rr.Body.String())
	}
	if cc := rr.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", cc)
	}

	var created WebWorkspaceSession
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created session: %v", err)
	}
	if created.Snapshot == nil || !svc.VerifySnapshotSignature(*created.Snapshot) {
		t.Fatalf("expected valid HMAC-SHA256 bootstrap snapshot signature")
	}
	if len(created.Routes) != 6 {
		t.Fatalf("expected 6 supported routes, got %d", len(created.Routes))
	}
	// Tampered snapshot must fail verification
	tampered := *created.Snapshot
	tampered.ActiveRoute = "/audit"
	if svc.VerifySnapshotSignature(tampered) {
		t.Fatalf("expected tampered snapshot signature verification to fail")
	}

	// Verify API/MCP secret is encrypted at rest in bbolt and decrypts cleanly
	if err := db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(apiKeysBucket).Get([]byte("k-01"))
		if raw == nil {
			t.Fatalf("expected encrypted api key in bbolt")
		}
		if bytes.Contains(raw, []byte(rawSecret)) {
			t.Fatalf("plaintext secret leaked in bbolt record")
		}
		return nil
	}); err != nil {
		t.Fatalf("view api keys bucket: %v", err)
	}
	plain, err := svc.DecryptAPIKeySecret("tenant-a", "ws-01", "k-01")
	if err != nil || plain != rawSecret {
		t.Fatalf("expected decrypted secret %q, got %q err=%v", rawSecret, plain, err)
	}

	// Idempotency replay with same key & body -> 201 replay
	rr = doJSONReq(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{
		"Idempotency-Key": "idem-f38-001",
	})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 idempotency replay, got %d replay=%q", rr.Code, rr.Header().Get("X-Idempotency-Replay"))
	}

	// Idempotency mismatch with same key & different body -> 409
	diffBody := []byte(`{"id":"ws-02","active_route":"/relays"}`)
	rr = doJSONReq(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{
		"Idempotency-Key": "idem-f38-001",
	})
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency payload mismatch, got %d: %s", rr.Code, rr.Body.String())
	}

	// GET via alias route
	rr = doJSONReq(mux, http.MethodGet, AliasRoute+"/ws-01", tok, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d: %s", rr.Code, rr.Body.String())
	}

	// PATCH with correct version -> 200 (version 2)
	rr = doJSONReq(mux, http.MethodPatch, CanonicalRoute+"/ws-01", tok, []byte(`{"version":1,"active_route":"/policies"}`), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH, got %d: %s", rr.Code, rr.Body.String())
	}
	var updated WebWorkspaceSession
	if err := json.Unmarshal(rr.Body.Bytes(), &updated); err != nil {
		t.Fatalf("decode updated session: %v", err)
	}
	if updated.Version != 2 || updated.ActiveRoute != "/policies" {
		t.Fatalf("unexpected updated session: %+v", updated)
	}

	// PATCH with stale version -> 409
	rr = doJSONReq(mux, http.MethodPatch, CanonicalRoute+"/ws-01", tok, []byte(`{"version":1,"active_route":"/audit"}`), nil)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale version PATCH, got %d: %s", rr.Code, rr.Body.String())
	}

	// DELETE cascading soft-delete -> 200
	rr = doJSONReq(mux, http.MethodDelete, CanonicalRoute+"/ws-01", tok, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d: %s", rr.Code, rr.Body.String())
	}

	// Non-resurrection checks
	rr = doJSONReq(mux, http.MethodGet, CanonicalRoute+"/ws-01", tok, nil, nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on GET after soft-delete, got %d", rr.Code)
	}
	rr = doJSONReq(mux, http.MethodPatch, CanonicalRoute+"/ws-01", tok, []byte(`{"version":3,"active_route":"/metering"}`), nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on PATCH after soft-delete, got %d", rr.Code)
	}
	rr = doJSONReq(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on POST resurrection of tombstoned session, got %d: %s", rr.Code, rr.Body.String())
	}
	if _, err := svc.DecryptAPIKeySecret("tenant-a", "ws-01", "k-01"); err == nil {
		t.Fatalf("expected cascaded soft-deleted api key to be inaccessible")
	}
}

func TestF38CrossTenantIDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	// Failing sibling service server to trigger OWN13_PROVIDER_UNAVAILABLE degraded fallback
	peerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer peerSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f38_persist.db")
	_, mux, guard, db := newTestEnv(t, dbPath, nil)

	tokA := issueToken(t, guard, "tenant-a", "actor-a", "admin")
	tokB := issueToken(t, guard, "tenant-b", "actor-b", "admin")

	// SSRF metadata endpoint rejection -> 400
	ssrfBody := []byte(`{"active_route":"/overview","hydration_probe_url":"https://169.254.169.254/latest/meta-data"}`)
	rr := doJSONReq(mux, http.MethodPost, CanonicalRoute, tokA, ssrfBody, nil)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for SSRF probe URL, got %d: %s", rr.Code, rr.Body.String())
	}

	// Create session for tenant A with test loopback probe URL
	createBody, _ := json.Marshal(map[string]any{
		"id":                  "ws-persist",
		"active_route":        "/fleet",
		"hydration_probe_url": peerSrv.URL + "/bootstrap",
	})
	rr = doJSONReq(mux, http.MethodPost, CanonicalRoute, tokA, createBody, nil)
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201 on create, got %d: %s", rr.Code, rr.Body.String())
	}

	// Cross-tenant IDOR: tenant B cannot GET, PATCH, or DELETE tenant A's session
	for _, tc := range []struct {
		method string
		body   []byte
	}{
		{http.MethodGet, nil},
		{http.MethodPatch, []byte(`{"version":1,"active_route":"/audit"}`)},
		{http.MethodDelete, nil},
	} {
		rr = doJSONReq(mux, tc.method, CanonicalRoute+"/ws-persist", tokB, tc.body, nil)
		if rr.Code != http.StatusNotFound {
			t.Fatalf("expected 404 cross-tenant %s, got %d", tc.method, rr.Code)
		}
	}

	// Probe triggers deterministic degraded fallback OWN13_PROVIDER_UNAVAILABLE
	rr = doJSONReq(mux, http.MethodPost, CanonicalRoute+"/ws-persist/probe", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded probe, got %d: %s", rr.Code, rr.Body.String())
	}
	var pr probeResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &pr); err != nil {
		t.Fatalf("decode probe response: %v", err)
	}
	if !pr.DegradedFallbackUsed || pr.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, pr)
	}

	// Close & reopen bbolt DB to verify persistence across restarts
	if err := db.Close(); err != nil {
		t.Fatalf("close db: %v", err)
	}
	_, mux2, guard2, db2 := newTestEnv(t, dbPath, nil)
	defer db2.Close()

	tokA2 := issueToken(t, guard2, "tenant-a", "actor-a", "viewer")
	rr = doJSONReq(mux2, http.MethodGet, CanonicalRoute+"/ws-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d: %s", rr.Code, rr.Body.String())
	}
	var reloaded WebWorkspaceSession
	if err := json.Unmarshal(rr.Body.Bytes(), &reloaded); err != nil {
		t.Fatalf("decode reloaded session: %v", err)
	}
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded fallback flag, got %+v", reloaded)
	}

	// Rate limiting -> 429 + Retry-After
	rlDBPath := filepath.Join(t.TempDir(), "f38_rl.db")
	_, rlMux, rlGuard, rlDB := newTestEnv(t, rlDBPath, ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueToken(t, rlGuard, "tenant-rl", "actor-rl", "viewer")
	for i := 0; i < 2; i++ {
		if rr := doJSONReq(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil); rr.Code != http.StatusOK {
			t.Fatalf("expected 200 for request %d, got %d", i+1, rr.Code)
		}
	}
	rr = doJSONReq(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 when rate limit exhausted, got %d", rr.Code)
	}
	if rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429")
	}
}
