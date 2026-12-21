package f47_pq_wg_psk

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

func newF47TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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
		EncryptionKey:        []byte("11223344556677889900aabbccddeeff"),
		HMACKey:              []byte("fedcba9876543210fedcba9876543210"),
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

func issueF47Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF47Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF47AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF47TestEnv(t, filepath.Join(t.TempDir(), "f47_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"peer_id":"peer-1","kem_algorithm":"ML-KEM-768","rotation_interval_secs":120,"hybrid_psk":"pq-secret-01"}`)
	if rr := doF47Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF47Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF47Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF47Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF47Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Tenant-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Tenant-Id, got %d", rr.Code)
	}
}

func TestF47CRUDAESGCMHMACIdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF47TestEnv(t, filepath.Join(t.TempDir(), "f47_crud.db"), nil)
	defer db.Close()

	tok := issueF47Token(t, guard, "tenant-a", "ops-1", "operator")

	// Rotation < 120s rejected -> 400
	if rr := doF47Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"peer_id":"p1","kem_algorithm":"ML-KEM-768","rotation_interval_secs":30,"hybrid_psk":"sec"}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for rotation < 120s, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"pq-01","peer_id":"wg-peer-eu-1","kem_algorithm":"ML-KEM-768","rotation_interval_secs":120,"hybrid_psk":"mlkem768-rolling-psk-1"}`)
	rr := doF47Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f47-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created PQPSKSession
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	if !svc.VerifyEpochSignature(created) {
		t.Fatalf("expected valid HMAC-SHA256 epoch signature")
	}
	plain, err := svc.DecryptHybridPSK(created)
	if err != nil || plain != "mlkem768-rolling-psk-1" {
		t.Fatalf("expected decrypted hybrid PSK match, got %q err=%v", plain, err)
	}

	rr = doF47Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f47-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"pq-02","peer_id":"wg-peer-us-2","kem_algorithm":"ML-KEM-768","rotation_interval_secs":180,"hybrid_psk":"other"}`)
	if rr := doF47Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f47-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	if rr := doF47Req(mux, http.MethodGet, AliasRoute+"/pq-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF47Req(mux, http.MethodPatch, CanonicalRoute+"/pq-01", tok, []byte(`{"version":1,"rotation_interval_secs":240}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF47Req(mux, http.MethodPatch, CanonicalRoute+"/pq-01", tok, []byte(`{"version":1,"rotation_interval_secs":300}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	if rr := doF47Req(mux, http.MethodDelete, CanonicalRoute+"/pq-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF47Req(mux, http.MethodGet, CanonicalRoute+"/pq-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF47Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF47IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	kemSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer kemSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f47_persist.db")
	_, mux, guard, db := newF47TestEnv(t, dbPath, nil)
	tokA := issueF47Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF47Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"peer_id":"p1","kem_algorithm":"ML-KEM-768","rotation_interval_secs":120,"hybrid_psk":"sec","exchange_probe_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF47Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":                     "pq-persist",
		"peer_id":                "wg-persist",
		"kem_algorithm":          KEMRosenpass,
		"rotation_interval_secs": 120,
		"hybrid_psk":             "persist-pq-psk",
		"exchange_probe_url":     kemSrv.URL + "/kem",
	})
	if rr := doF47Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF47Req(mux, http.MethodGet, CanonicalRoute+"/pq-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF47Req(mux, http.MethodPost, CanonicalRoute+"/pq-persist/rotate", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded rotate, got %d", rr.Code)
	}
	var rot rotateResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &rot)
	if !rot.DegradedFallbackUsed || rot.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, rot)
	}

	_ = db.Close()
	_, mux2, guard2, db2 := newF47TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF47Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF47Req(mux2, http.MethodGet, CanonicalRoute+"/pq-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded PQPSKSession
	_ = json.Unmarshal(rr.Body.Bytes(), &reloaded)
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF47TestEnv(t, filepath.Join(t.TempDir(), "f47_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF47Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF47Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF47Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF47Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
