package f41_amneziawg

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

func newF41TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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

func issueF41Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF41Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF41AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF41TestEnv(t, filepath.Join(t.TempDir(), "f41_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"profile_name":"dpi-stealth-1","jc":4,"jmin":40,"jmax":70,"s1":30,"s2":120,"h1":101,"h2":202,"h3":303,"h4":404,"pre_shared_key":"super-secret-wg-psk"}`)
	if rr := doF41Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF41Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF41Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF41Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF41Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Actor-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Actor-Id, got %d", rr.Code)
	}
}

func TestF41CRUDAESGCMHMACIdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF41TestEnv(t, filepath.Join(t.TempDir(), "f41_crud.db"), nil)
	defer db.Close()

	tok := issueF41Token(t, guard, "tenant-a", "ops-1", "operator")

	// Invalid S1+56==S2 -> 400
	badBody := []byte(`{"profile_name":"bad","jc":4,"jmin":40,"jmax":70,"s1":10,"s2":66,"h1":1,"h2":2,"h3":3,"h4":4,"pre_shared_key":"psk"}`)
	if rr := doF41Req(mux, http.MethodPost, CanonicalRoute, tok, badBody, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid s1/s2, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"awg-01","profile_name":"isp-bypass-eu","jc":5,"jmin":40,"jmax":120,"s1":32,"s2":140,"h1":1001,"h2":2002,"h3":3003,"h4":4004,"pre_shared_key":"my-wg-preshared-key-01"}`)
	rr := doF41Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f41-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created AmneziaWGProfile
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created: %v", err)
	}
	if !svc.VerifyProfileSignature(created) {
		t.Fatalf("expected valid HMAC-SHA256 profile signature")
	}
	plainPSK, err := svc.DecryptPSK(created)
	if err != nil || plainPSK != "my-wg-preshared-key-01" {
		t.Fatalf("expected decrypted PSK match, got %q err=%v", plainPSK, err)
	}

	// Idempotency replay & 409 mismatch
	rr = doF41Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f41-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"awg-02","profile_name":"other","jc":6,"jmin":40,"jmax":120,"s1":32,"s2":140,"h1":1001,"h2":2002,"h3":3003,"h4":4004,"pre_shared_key":"other"}`)
	rr = doF41Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f41-1"})
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	// Alias route GET + optimistic lock PATCH
	if rr := doF41Req(mux, http.MethodGet, AliasRoute+"/awg-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF41Req(mux, http.MethodPatch, CanonicalRoute+"/awg-01", tok, []byte(`{"version":1,"jc":8}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF41Req(mux, http.MethodPatch, CanonicalRoute+"/awg-01", tok, []byte(`{"version":1,"jc":9}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	// Soft-delete non-resurrection
	if rr := doF41Req(mux, http.MethodDelete, CanonicalRoute+"/awg-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF41Req(mux, http.MethodGet, CanonicalRoute+"/awg-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF41Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF41IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	tunerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer tunerSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f41_persist.db")
	_, mux, guard, db := newF41TestEnv(t, dbPath, nil)
	tokA := issueF41Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF41Token(t, guard, "tenant-b", "admin-b", "admin")

	// SSRF metadata block
	ssrf := []byte(`{"profile_name":"ssrf","jc":4,"jmin":40,"jmax":70,"s1":30,"s2":120,"h1":1,"h2":2,"h3":3,"h4":4,"pre_shared_key":"psk","tuner_probe_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF41Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":              "awg-persist",
		"profile_name":    "stealth-persist",
		"jc":              4,
		"jmin":            40,
		"jmax":            90,
		"s1":              24,
		"s2":              128,
		"h1":              11,
		"h2":              22,
		"h3":              33,
		"h4":              44,
		"pre_shared_key":  "persist-psk",
		"tuner_probe_url": tunerSrv.URL + "/tune",
	})
	if rr := doF41Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rr.Code, rr.Body.String())
	}

	// Cross-tenant IDOR
	if rr := doF41Req(mux, http.MethodGet, CanonicalRoute+"/awg-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	// Tune degraded fallback
	rr := doF41Req(mux, http.MethodPost, CanonicalRoute+"/awg-persist/tune", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded tune, got %d", rr.Code)
	}
	var tr tuneResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &tr)
	if !tr.DegradedFallbackUsed || tr.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, tr)
	}

	// Reopen bbolt persistence check
	_ = db.Close()
	_, mux2, guard2, db2 := newF41TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF41Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF41Req(mux2, http.MethodGet, CanonicalRoute+"/awg-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded AmneziaWGProfile
	_ = json.Unmarshal(rr.Body.Bytes(), &reloaded)
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	// Rate limit 429
	_, rlMux, rlGuard, rlDB := newF41TestEnv(t, filepath.Join(t.TempDir(), "f41_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF41Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF41Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF41Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF41Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
