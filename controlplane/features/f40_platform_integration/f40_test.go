package f40_platform_integration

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

func TestF40AuthRBACAndSpoofedHeaderFailClosed(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "f40_auth.db")
	_, mux, guard, db := newTestEnv(t, dbPath, nil)
	defer db.Close()

	payload := []byte(`{"platform_id":"P8","participating_repos":["R13","R25","R28"],"zed_token":"zed-1001"}`)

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

	// Viewer role attempting POST -> 403
	viewerTok := issueToken(t, guard, "tenant-a", "actor-viewer", "viewer")
	rr = doJSONReq(mux, http.MethodPost, CanonicalRoute, viewerTok, payload, nil)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d: %s", rr.Code, rr.Body.String())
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

func TestF40CRUDCloudEventHMACIdempotencyOptimisticLockAndSoftDelete(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "f40_crud.db")
	svc, mux, guard, db := newTestEnv(t, dbPath, nil)
	defer db.Close()

	tok := issueToken(t, guard, "tenant-a", "actor-ops", "operator")

	// Unsupported repo -> 400
	rr := doJSONReq(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"platform_id":"P8","participating_repos":["R99"],"zed_token":"zed-1"}`), nil)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsupported repo, got %d: %s", rr.Code, rr.Body.String())
	}

	// Invalid platform_id -> 400
	rr = doJSONReq(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"platform_id":"P7","participating_repos":["R28"],"zed_token":"zed-1"}`), nil)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid platform_id, got %d: %s", rr.Code, rr.Body.String())
	}

	// POST create binding with Idempotency-Key -> 201
	createBody := []byte(`{"id":"p8-01","platform_id":"P8","participating_repos":["R32","R13","R25","R28","R31"],"zed_token":"zed-token-v1","standalone_mode":true}`)
	rr = doJSONReq(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{
		"Idempotency-Key": "idem-f40-001",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201 on create, got %d: %s", rr.Code, rr.Body.String())
	}
	if cc := rr.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", cc)
	}

	var created PlatformIntegrationBinding
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created binding: %v", err)
	}
	if created.LatestEvent == nil || !svc.VerifyCloudEventSignature(*created.LatestEvent) {
		t.Fatalf("expected valid HMAC-SHA256 CloudEvent signature")
	}
	// Verify tampered CloudEvent fails constant-time signature verification
	tampered := *created.LatestEvent
	tampered.ZedToken = "zed-tampered"
	if svc.VerifyCloudEventSignature(tampered) {
		t.Fatalf("expected tampered CloudEvent signature verification to fail")
	}

	// Idempotency replay with same key & body -> 201 replay
	rr = doJSONReq(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{
		"Idempotency-Key": "idem-f40-001",
	})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 idempotency replay, got %d replay=%q", rr.Code, rr.Header().Get("X-Idempotency-Replay"))
	}

	// Idempotency mismatch with same key & different body -> 409
	diffBody := []byte(`{"id":"p8-02","platform_id":"P8","participating_repos":["R28"],"zed_token":"zed-token-v2"}`)
	rr = doJSONReq(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{
		"Idempotency-Key": "idem-f40-001",
	})
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency payload mismatch, got %d: %s", rr.Code, rr.Body.String())
	}

	// GET via alias route
	rr = doJSONReq(mux, http.MethodGet, AliasRoute+"/p8-01", tok, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d: %s", rr.Code, rr.Body.String())
	}

	// PATCH with correct version -> 200 (version 2)
	rr = doJSONReq(mux, http.MethodPatch, CanonicalRoute+"/p8-01", tok, []byte(`{"version":1,"zed_token":"zed-token-v2","status":"active"}`), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH, got %d: %s", rr.Code, rr.Body.String())
	}
	var updated PlatformIntegrationBinding
	if err := json.Unmarshal(rr.Body.Bytes(), &updated); err != nil {
		t.Fatalf("decode updated binding: %v", err)
	}
	if updated.Version != 2 || updated.ZedToken != "zed-token-v2" {
		t.Fatalf("unexpected updated binding: %+v", updated)
	}

	// PATCH with stale version -> 409
	rr = doJSONReq(mux, http.MethodPatch, CanonicalRoute+"/p8-01", tok, []byte(`{"version":1,"zed_token":"zed-stale"}`), nil)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale version PATCH, got %d: %s", rr.Code, rr.Body.String())
	}

	// GET CloudEvents log -> 2 events (create, update)
	rr = doJSONReq(mux, http.MethodGet, CanonicalRoute+"/p8-01/cloudevents", tok, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on cloudevents list, got %d: %s", rr.Code, rr.Body.String())
	}

	// DELETE soft-delete -> 200
	rr = doJSONReq(mux, http.MethodDelete, CanonicalRoute+"/p8-01", tok, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d: %s", rr.Code, rr.Body.String())
	}

	// Non-resurrection checks
	rr = doJSONReq(mux, http.MethodGet, CanonicalRoute+"/p8-01", tok, nil, nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on GET after soft-delete, got %d", rr.Code)
	}
	rr = doJSONReq(mux, http.MethodPatch, CanonicalRoute+"/p8-01", tok, []byte(`{"version":3,"status":"active"}`), nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on PATCH after soft-delete, got %d", rr.Code)
	}
	rr = doJSONReq(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on POST resurrection of tombstoned binding, got %d: %s", rr.Code, rr.Body.String())
	}
}

func TestF40CrossTenantIDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	// Failing peer bridge server to exercise OWN05_PROVIDER_UNAVAILABLE degraded standalone fallback
	peerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer peerSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f40_persist.db")
	_, mux, guard, db := newTestEnv(t, dbPath, nil)

	tokA := issueToken(t, guard, "tenant-a", "actor-a", "admin")
	tokB := issueToken(t, guard, "tenant-b", "actor-b", "admin")

	// SSRF metadata endpoint rejection -> 400
	ssrfBody := []byte(`{"platform_id":"P8","participating_repos":["R28"],"zed_token":"zed-ssrf","peer_bridge_url":"https://169.254.169.254/latest/meta-data"}`)
	rr := doJSONReq(mux, http.MethodPost, CanonicalRoute, tokA, ssrfBody, nil)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for SSRF peer_bridge_url, got %d: %s", rr.Code, rr.Body.String())
	}

	// Create binding for tenant A with test loopback peer URL
	createBody, _ := json.Marshal(map[string]any{
		"id":                  "p8-persist",
		"platform_id":         "P8",
		"participating_repos": []string{"R13", "R25", "R28", "R31", "R32"},
		"zed_token":           "zed-persist-1",
		"peer_bridge_url":     peerSrv.URL + "/p8-bridge",
	})
	rr = doJSONReq(mux, http.MethodPost, CanonicalRoute, tokA, createBody, nil)
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201 on create, got %d: %s", rr.Code, rr.Body.String())
	}

	// Cross-tenant IDOR: tenant B cannot GET, PATCH, or DELETE tenant A's binding
	for _, tc := range []struct {
		method string
		body   []byte
	}{
		{http.MethodGet, nil},
		{http.MethodPatch, []byte(`{"version":1,"status":"draining"}`)},
		{http.MethodDelete, nil},
	} {
		rr = doJSONReq(mux, tc.method, CanonicalRoute+"/p8-persist", tokB, tc.body, nil)
		if rr.Code != http.StatusNotFound {
			t.Fatalf("expected 404 cross-tenant %s, got %d", tc.method, rr.Code)
		}
	}

	// Peer dispatch triggers deterministic standalone degraded fallback (OWN05_PROVIDER_UNAVAILABLE)
	rr = doJSONReq(mux, http.MethodPost, CanonicalRoute+"/p8-persist/dispatch", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded dispatch, got %d: %s", rr.Code, rr.Body.String())
	}
	var dr dispatchResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &dr); err != nil {
		t.Fatalf("decode dispatch response: %v", err)
	}
	if !dr.DegradedFallbackUsed || !dr.StandaloneMode || dr.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded standalone fallback %s, got %+v", ErrCodeProviderUnavailable, dr)
	}

	// Close & reopen bbolt DB to verify persistence across restarts
	if err := db.Close(); err != nil {
		t.Fatalf("close db: %v", err)
	}
	_, mux2, guard2, db2 := newTestEnv(t, dbPath, nil)
	defer db2.Close()

	tokA2 := issueToken(t, guard2, "tenant-a", "actor-a", "viewer")
	rr = doJSONReq(mux2, http.MethodGet, CanonicalRoute+"/p8-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d: %s", rr.Code, rr.Body.String())
	}
	var reloaded PlatformIntegrationBinding
	if err := json.Unmarshal(rr.Body.Bytes(), &reloaded); err != nil {
		t.Fatalf("decode reloaded binding: %v", err)
	}
	if !reloaded.DegradedFallbackUsed || !reloaded.StandaloneMode || reloaded.LastDispatchCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded standalone fallback state, got %+v", reloaded)
	}

	// Rate limiting -> 429 with Retry-After header
	rlDBPath := filepath.Join(t.TempDir(), "f40_rl.db")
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
