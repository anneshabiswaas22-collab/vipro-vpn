package f36_multi_region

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

func TestF36AuthAndSpoofedHeaderFailClosed(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "f36_auth.db")
	_, mux, guard, db := newTestEnv(t, dbPath, nil)
	defer db.Close()

	payload := []byte(`{"home_region":"us-east-1","replica_regions":["eu-west-1"]}`)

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

func TestF36CRUDIdempotencySnapshotAndOptimisticLock(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "f36_crud.db")
	svc, mux, guard, db := newTestEnv(t, dbPath, nil)
	defer db.Close()

	tok := issueToken(t, guard, "tenant-a", "actor-ops", "operator")

	// Invalid region -> 400
	rr := doJSONReq(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"home_region":"mars-1","replica_regions":["eu-west-1"]}`), nil)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid region, got %d: %s", rr.Code, rr.Body.String())
	}

	// Replica duplicating home region -> 400
	rr = doJSONReq(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"home_region":"us-east-1","replica_regions":["us-east-1"]}`), nil)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for duplicate replica region, got %d: %s", rr.Code, rr.Body.String())
	}

	// POST register shard with Idempotency-Key -> 201
	createBody := []byte(`{"id":"sh-01","home_region":"us-east-1","replica_regions":["eu-west-1","ap-south-1"],"replication_lag_ms":25}`)
	rr = doJSONReq(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{
		"Idempotency-Key": "idem-f36-001",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201 on register, got %d: %s", rr.Code, rr.Body.String())
	}
	if cc := rr.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", cc)
	}

	var created RegionalShard
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created shard: %v", err)
	}
	if created.Snapshot == nil || !svc.VerifySnapshotSignature(*created.Snapshot) {
		t.Fatalf("expected valid HMAC-SHA256 snapshot signature")
	}

	// Idempotency replay with same key & body -> 201 replay
	rr = doJSONReq(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{
		"Idempotency-Key": "idem-f36-001",
	})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 idempotency replay, got %d replay=%q", rr.Code, rr.Header().Get("X-Idempotency-Replay"))
	}

	// Idempotency mismatch with same key & different body -> 409
	diffBody := []byte(`{"id":"sh-02","home_region":"us-west-2","replica_regions":["eu-central-1"]}`)
	rr = doJSONReq(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{
		"Idempotency-Key": "idem-f36-001",
	})
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency payload mismatch, got %d: %s", rr.Code, rr.Body.String())
	}

	// GET via alias route
	rr = doJSONReq(mux, http.MethodGet, AliasRoute+"/sh-01", tok, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d: %s", rr.Code, rr.Body.String())
	}

	// PATCH failover with correct version -> 200 (version 2)
	rr = doJSONReq(mux, http.MethodPatch, CanonicalRoute+"/sh-01", tok, []byte(`{"version":1,"home_region":"eu-west-1","quorum_state":"failover"}`), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH failover, got %d: %s", rr.Code, rr.Body.String())
	}
	var updated RegionalShard
	if err := json.Unmarshal(rr.Body.Bytes(), &updated); err != nil {
		t.Fatalf("decode updated shard: %v", err)
	}
	if updated.Version != 2 || updated.QuorumState != QuorumFailover || updated.HomeRegion != "eu-west-1" {
		t.Fatalf("unexpected updated shard: %+v", updated)
	}

	// PATCH with stale version -> 409
	rr = doJSONReq(mux, http.MethodPatch, CanonicalRoute+"/sh-01", tok, []byte(`{"version":1,"quorum_state":"draining"}`), nil)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale version PATCH, got %d: %s", rr.Code, rr.Body.String())
	}

	// DELETE soft-delete -> 200
	rr = doJSONReq(mux, http.MethodDelete, CanonicalRoute+"/sh-01", tok, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d: %s", rr.Code, rr.Body.String())
	}

	// Non-resurrection checks
	rr = doJSONReq(mux, http.MethodGet, CanonicalRoute+"/sh-01", tok, nil, nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on GET after soft-delete, got %d", rr.Code)
	}
	rr = doJSONReq(mux, http.MethodPatch, CanonicalRoute+"/sh-01", tok, []byte(`{"version":3,"quorum_state":"healthy"}`), nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on PATCH after soft-delete, got %d", rr.Code)
	}
	rr = doJSONReq(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on POST resurrection of tombstoned shard, got %d: %s", rr.Code, rr.Body.String())
	}
}

func TestF36CrossTenantIDORRateLimitDegradedFallbackAndPersistence(t *testing.T) {
	// Failing peer region server to exercise CORE36_PROVIDER_UNAVAILABLE degraded fallback
	peerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer peerSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f36_persist.db")
	_, mux, guard, db := newTestEnv(t, dbPath, nil)

	tokA := issueToken(t, guard, "tenant-a", "actor-a", "admin")
	tokB := issueToken(t, guard, "tenant-b", "actor-b", "admin")

	// SSRF metadata endpoint rejection -> 400
	ssrfBody := []byte(`{"home_region":"us-east-1","replica_regions":["eu-west-1"],"peer_probe_url":"https://169.254.169.254/latest/meta-data"}`)
	rr := doJSONReq(mux, http.MethodPost, CanonicalRoute, tokA, ssrfBody, nil)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for SSRF probe URL, got %d: %s", rr.Code, rr.Body.String())
	}

	// Register shard for tenant A with test loopback probe URL
	createBody, _ := json.Marshal(map[string]any{
		"id":              "sh-persist",
		"home_region":     "us-east-1",
		"replica_regions": []string{"eu-west-1"},
		"peer_probe_url":  peerSrv.URL + "/healthz",
	})
	rr = doJSONReq(mux, http.MethodPost, CanonicalRoute, tokA, createBody, nil)
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201 on register, got %d: %s", rr.Code, rr.Body.String())
	}

	// Cross-tenant IDOR: tenant B cannot GET, PATCH, or DELETE tenant A's shard
	for _, tc := range []struct {
		method string
		body   []byte
	}{
		{http.MethodGet, nil},
		{http.MethodPatch, []byte(`{"version":1,"quorum_state":"draining"}`)},
		{http.MethodDelete, nil},
	} {
		rr = doJSONReq(mux, tc.method, CanonicalRoute+"/sh-persist", tokB, tc.body, nil)
		if rr.Code != http.StatusNotFound {
			t.Fatalf("expected 404 cross-tenant %s, got %d", tc.method, rr.Code)
		}
	}

	// Probe triggers degraded fallback
	rr = doJSONReq(mux, http.MethodPost, CanonicalRoute+"/sh-persist/probe", tokA, nil, nil)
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
	rr = doJSONReq(mux2, http.MethodGet, CanonicalRoute+"/sh-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d: %s", rr.Code, rr.Body.String())
	}
	var reloaded RegionalShard
	if err := json.Unmarshal(rr.Body.Bytes(), &reloaded); err != nil {
		t.Fatalf("decode reloaded shard: %v", err)
	}
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded fallback flag, got %+v", reloaded)
	}

	// Rate limiting -> 429
	rlDBPath := filepath.Join(t.TempDir(), "f36_rl.db")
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
