package f71_multiwan_failover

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

func newF71TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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

func issueF71Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF71Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF71AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF71TestEnv(t, filepath.Join(t.TempDir(), "f71_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"profile_name":"mobile-roam","primary_link":"wifi","failover_link":"cellular_5g","failover_threshold_ms":250}`)
	if rr := doF71Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF71Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF71Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF71Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF71Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Actor-Permissions": "all"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Actor-Permissions, got %d", rr.Code)
	}
}

func TestF71CRUDHMACIdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF71TestEnv(t, filepath.Join(t.TempDir(), "f71_crud.db"), nil)
	defer db.Close()

	tok := issueF71Token(t, guard, "tenant-a", "ops-1", "operator")

	if rr := doF71Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"profile_name":"bad","primary_link":"wifi","failover_link":"wifi","failover_threshold_ms":250}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for identical primary/failover links, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"mwan-01","profile_name":"road-warrior","primary_link":"wifi","failover_link":"cellular_5g","failover_threshold_ms":200}`)
	rr := doF71Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f71-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created MultiWANProfile
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	if !svc.VerifyProfileSignature(created) {
		t.Fatalf("expected valid HMAC-SHA256 profile signature")
	}

	rr = doF71Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f71-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"mwan-02","profile_name":"other","primary_link":"ethernet","failover_link":"starlink","failover_threshold_ms":500}`)
	if rr := doF71Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f71-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	if rr := doF71Req(mux, http.MethodGet, AliasRoute+"/mwan-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF71Req(mux, http.MethodPatch, CanonicalRoute+"/mwan-01", tok, []byte(`{"version":1,"failover_threshold_ms":150}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF71Req(mux, http.MethodPatch, CanonicalRoute+"/mwan-01", tok, []byte(`{"version":1,"failover_threshold_ms":900}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	if rr := doF71Req(mux, http.MethodDelete, CanonicalRoute+"/mwan-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF71Req(mux, http.MethodGet, CanonicalRoute+"/mwan-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF71Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF71IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer probeSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f71_persist.db")
	_, mux, guard, db := newF71TestEnv(t, dbPath, nil)
	tokA := issueF71Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF71Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"profile_name":"ssrf","primary_link":"wifi","failover_link":"cellular_5g","failover_threshold_ms":200,"probe_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF71Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":                    "mwan-persist",
		"profile_name":          "persist-mwan",
		"primary_link":          "wifi",
		"failover_link":         "cellular_5g",
		"failover_threshold_ms": 300,
		"probe_url":             probeSrv.URL + "/wan-health",
	})
	if rr := doF71Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF71Req(mux, http.MethodGet, CanonicalRoute+"/mwan-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF71Req(mux, http.MethodPost, CanonicalRoute+"/mwan-persist/probe", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded probe, got %d", rr.Code)
	}
	var pr probeResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &pr)
	if !pr.DegradedFallbackUsed || pr.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, pr)
	}

	_ = db.Close()
	_, mux2, guard2, db2 := newF71TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF71Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF71Req(mux2, http.MethodGet, CanonicalRoute+"/mwan-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded MultiWANProfile
	_ = json.Unmarshal(rr.Body.Bytes(), &reloaded)
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF71TestEnv(t, filepath.Join(t.TempDir(), "f71_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF71Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF71Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF71Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF71Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
