package f64_battery_wg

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

func newF64TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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

func issueF64Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF64Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF64AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF64TestEnv(t, filepath.Join(t.TempDir(), "f64_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"profile_name":"ios-default","power_mode":"balanced","keepalive_secs":45,"idle_sleep_secs":300,"wake_on_push":true}`)
	if rr := doF64Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF64Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF64Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF64Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF64Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Tenant-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Tenant-Id, got %d", rr.Code)
	}
}

func TestF64CRUDHMACIdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF64TestEnv(t, filepath.Join(t.TempDir(), "f64_crud.db"), nil)
	defer db.Close()

	tok := issueF64Token(t, guard, "tenant-a", "ops-1", "operator")

	// Reject invalid power_mode and out-of-range keepalive/idle_sleep.
	if rr := doF64Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"profile_name":"bad","power_mode":"turbo","keepalive_secs":45,"idle_sleep_secs":300}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid power_mode, got %d", rr.Code)
	}
	if rr := doF64Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"profile_name":"bad","power_mode":"balanced","keepalive_secs":5,"idle_sleep_secs":300}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for keepalive_secs < 15, got %d", rr.Code)
	}
	if rr := doF64Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"profile_name":"bad","power_mode":"ultra_saver","keepalive_secs":60,"idle_sleep_secs":9000}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for idle_sleep_secs > 3600, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"prof-01","profile_name":"android-commute","power_mode":"ultra_saver","keepalive_secs":120,"idle_sleep_secs":600,"wake_on_push":true}`)
	rr := doF64Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f64-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created BatteryAdaptiveProfile
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created: %v", err)
	}
	if created.PowerMode != "ultra_saver" || created.KeepaliveSecs != 120 || created.IdleSleepSecs != 600 || !created.WakeOnPush {
		t.Fatalf("unexpected created profile fields: %+v", created)
	}
	if !svc.VerifyProfileSignature(created) {
		t.Fatalf("expected valid HMAC-SHA256 profile signature")
	}
	tampered := created
	tampered.KeepaliveSecs = 15
	if svc.VerifyProfileSignature(tampered) {
		t.Fatalf("expected tampered profile signature verification to fail")
	}

	// Idempotency replay & conflict.
	rr = doF64Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f64-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"prof-02","profile_name":"other","power_mode":"performance","keepalive_secs":15,"idle_sleep_secs":30,"wake_on_push":false}`)
	if rr := doF64Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f64-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	// Alias GET & optimistic locking PATCH.
	if rr := doF64Req(mux, http.MethodGet, AliasRoute+"/prof-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF64Req(mux, http.MethodPatch, CanonicalRoute+"/prof-01", tok, []byte(`{"version":1,"power_mode":"balanced","keepalive_secs":60}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF64Req(mux, http.MethodPatch, CanonicalRoute+"/prof-01", tok, []byte(`{"version":1,"power_mode":"performance"}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	// Soft-delete & non-resurrection.
	if rr := doF64Req(mux, http.MethodDelete, CanonicalRoute+"/prof-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF64Req(mux, http.MethodGet, CanonicalRoute+"/prof-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF64Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF64IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer probeSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f64_persist.db")
	_, mux, guard, db := newF64TestEnv(t, dbPath, nil)
	tokA := issueF64Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF64Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"profile_name":"ssrf","power_mode":"balanced","keepalive_secs":45,"idle_sleep_secs":300,"push_probe_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF64Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":              "prof-persist",
		"profile_name":    "persist-mobile",
		"power_mode":      "balanced",
		"keepalive_secs":  30,
		"idle_sleep_secs": 180,
		"wake_on_push":    true,
		"push_probe_url":  probeSrv.URL + "/push-wake",
	})
	if rr := doF64Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF64Req(mux, http.MethodGet, CanonicalRoute+"/prof-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF64Req(mux, http.MethodPost, CanonicalRoute+"/prof-persist/probe", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded probe, got %d", rr.Code)
	}
	var pr probeResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &pr)
	if !pr.DegradedFallbackUsed || pr.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, pr)
	}

	_ = db.Close()
	_, mux2, guard2, db2 := newF64TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF64Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF64Req(mux2, http.MethodGet, CanonicalRoute+"/prof-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded BatteryAdaptiveProfile
	_ = json.Unmarshal(rr.Body.Bytes(), &reloaded)
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF64TestEnv(t, filepath.Join(t.TempDir(), "f64_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF64Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF64Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF64Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF64Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
