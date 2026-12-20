package f37_federation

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

func newF37TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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
	svc, err := NewService(Config{
		DB:                   db,
		Guard:                guard,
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

func issueF37Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF37Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF37AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF37TestEnv(t, filepath.Join(t.TempDir(), "f37_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"peer_org_id":"org-partner-1","peer_endpoint_url":"https://federation.example.com/cap","capability_scopes":["vpn.mesh.read"]}`)
	if rr := doF37Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF37Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF37Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF37Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF37Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Tenant-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Tenant-Id, got %d", rr.Code)
	}
}

func TestF37CRUDEd25519IdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF37TestEnv(t, filepath.Join(t.TempDir(), "f37_crud.db"), nil)
	defer db.Close()

	tok := issueF37Token(t, guard, "tenant-a", "ops-1", "operator")
	createBody := []byte(`{"id":"fed-01","peer_org_id":"org-eu-01","peer_endpoint_url":"https://partner.example.com/handshake","capability_scopes":["marketplace.read","mesh.peer"],"dataset_slug":"exit-reputation-v1","access_tier":"partner"}`)

	rr := doF37Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f37-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d cc=%q body=%s", rr.Code, rr.Header().Get("Cache-Control"), rr.Body.String())
	}
	var created FederationLink
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created: %v", err)
	}
	if !svc.VerifyHandshakeSignature(created) {
		t.Fatalf("expected valid Ed25519 handshake signature")
	}

	// Idempotency replay & payload mismatch
	rr = doF37Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f37-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"fed-02","peer_org_id":"org-us-02","peer_endpoint_url":"https://other.example.com/handshake","capability_scopes":["mesh.peer"]}`)
	rr = doF37Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f37-1"})
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	// Alias route GET + optimistic lock PATCH
	if rr := doF37Req(mux, http.MethodGet, AliasRoute+"/fed-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF37Req(mux, http.MethodPatch, CanonicalRoute+"/fed-01", tok, []byte(`{"version":1,"trust_state":"verified"}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d: %s", rr.Code, rr.Body.String())
	}
	if rr := doF37Req(mux, http.MethodPatch, CanonicalRoute+"/fed-01", tok, []byte(`{"version":1,"trust_state":"revoked"}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	// Soft-delete non-resurrection
	if rr := doF37Req(mux, http.MethodDelete, CanonicalRoute+"/fed-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF37Req(mux, http.MethodGet, CanonicalRoute+"/fed-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF37Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF37IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	peerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer peerSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f37_persist.db")
	_, mux, guard, db := newF37TestEnv(t, dbPath, nil)
	tokA := issueF37Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF37Token(t, guard, "tenant-b", "admin-b", "admin")

	// SSRF metadata block
	ssrf := []byte(`{"peer_org_id":"org-ssrf","peer_endpoint_url":"http://169.254.169.254/latest/meta-data","capability_scopes":["mesh.read"]}`)
	if rr := doF37Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":                "fed-persist",
		"peer_org_id":       "org-peer-fail",
		"peer_endpoint_url": peerSrv.URL + "/negotiate",
		"capability_scopes": []string{"mesh.peer"},
	})
	if rr := doF37Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rr.Code, rr.Body.String())
	}

	// Cross-tenant IDOR
	if rr := doF37Req(mux, http.MethodGet, CanonicalRoute+"/fed-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	// Negotiate degraded fallback
	rr := doF37Req(mux, http.MethodPost, CanonicalRoute+"/fed-persist/negotiate", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded negotiate, got %d", rr.Code)
	}
	var nr negotiateResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &nr)
	if !nr.DegradedFallbackUsed || nr.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, nr)
	}

	// Reopen bbolt persistence check
	_ = db.Close()
	_, mux2, guard2, db2 := newF37TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF37Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF37Req(mux2, http.MethodGet, CanonicalRoute+"/fed-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded FederationLink
	_ = json.Unmarshal(rr.Body.Bytes(), &reloaded)
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	// Rate limit 429
	_, rlMux, rlGuard, rlDB := newF37TestEnv(t, filepath.Join(t.TempDir(), "f37_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF37Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF37Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF37Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF37Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
