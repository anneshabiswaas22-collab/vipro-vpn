package f79_ai_copilot_registry

import (
	"bytes"
	"crypto/ed25519"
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

func newF79TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
	t.Helper()
	db, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("open bbolt: %v", err)
	}
	guard, err := auth.NewGuard(db, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		_ = db.Close()
		t.Fatalf("new guard: %v", err)
	}
	priv := ed25519.NewKeyFromSeed([]byte("79797979797979797979797979797979"))
	svc, err := NewService(Config{
		DB:                   db,
		Guard:                guard,
		SigningPrivKey:       priv,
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

func issueF79Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF79Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	return rr
}

func TestF79AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF79TestEnv(t, filepath.Join(t.TempDir(), "f79_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"model_name":"gemma-2-9b-policy","license_tier":"gemma_terms","quantization":"q4_k_m","max_context_tokens":8192}`)
	if rr := doF79Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF79Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF79Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF79Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF79Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Tenant-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Tenant-Id, got %d", rr.Code)
	}
}

func TestF79CRUDEd25519IdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF79TestEnv(t, filepath.Join(t.TempDir(), "f79_crud.db"), nil)
	defer db.Close()

	tok := issueF79Token(t, guard, "tenant-a", "ops-1", "operator")

	if rr := doF79Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"model_name":"bad-lic","license_tier":"proprietary","quantization":"fp16","max_context_tokens":4096}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid license_tier, got %d", rr.Code)
	}
	if rr := doF79Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"model_name":"bad-quant","license_tier":"apache_2_0","quantization":"fp8","max_context_tokens":4096}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid quantization, got %d", rr.Code)
	}
	if rr := doF79Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"model_name":"bad-ctx","license_tier":"mit","quantization":"int4","max_context_tokens":512}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid max_context_tokens, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"cml-01","model_name":"vipro-policy-copilot-8b","license_tier":"apache_2_0","quantization":"q8_0","max_context_tokens":32768}`)
	rr := doF79Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f79-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created CopilotModelEntry
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	if len(created.AttestationDigest) != 64 || !svc.VerifyModelAttestation(created) {
		t.Fatalf("expected valid attestation digest and Ed25519 signature")
	}

	rr = doF79Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f79-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"cml-02","model_name":"research-copilot-27b","license_tier":"research_only","quantization":"q4_k_m","max_context_tokens":131072}`)
	if rr := doF79Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f79-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	if rr := doF79Req(mux, http.MethodGet, AliasRoute+"/cml-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF79Req(mux, http.MethodPatch, CanonicalRoute+"/cml-01", tok, []byte(`{"version":1,"quantization":"q4_k_m","max_context_tokens":65536}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF79Req(mux, http.MethodPatch, CanonicalRoute+"/cml-01", tok, []byte(`{"version":1,"quantization":"int4"}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	if rr := doF79Req(mux, http.MethodDelete, CanonicalRoute+"/cml-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF79Req(mux, http.MethodGet, CanonicalRoute+"/cml-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF79Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF79IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer probeSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f79_persist.db")
	_, mux, guard, db := newF79TestEnv(t, dbPath, nil)
	tokA := issueF79Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF79Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"model_name":"ssrf-test","license_tier":"mit","quantization":"fp16","max_context_tokens":4096,"inference_endpoint_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF79Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":                     "cml-persist",
		"model_name":             "persist-copilot-model",
		"license_tier":           LicenseGemmaTerms,
		"quantization":           QuantINT4,
		"max_context_tokens":     16384,
		"inference_endpoint_url": probeSrv.URL + "/health",
	})
	if rr := doF79Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF79Req(mux, http.MethodGet, CanonicalRoute+"/cml-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF79Req(mux, http.MethodPost, CanonicalRoute+"/cml-persist/probe", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded probe, got %d", rr.Code)
	}
	var pr probeResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &pr)
	if !pr.DegradedFallbackUsed || pr.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, pr)
	}

	_ = db.Close()
	_, mux2, guard2, db2 := newF79TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF79Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF79Req(mux2, http.MethodGet, CanonicalRoute+"/cml-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded CopilotModelEntry
	_ = json.Unmarshal(rr.Body.Bytes(), &reloaded)
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF79TestEnv(t, filepath.Join(t.TempDir(), "f79_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF79Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF79Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF79Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF79Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
