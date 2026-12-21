package f55_split_tunnel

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

func newF55TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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

func issueF55Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF55Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF55AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF55TestEnv(t, filepath.Join(t.TempDir(), "f55_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"profile_name":"corp-macos","platform":"macos","mode":"exclude","app_identifiers":["com.apple.Safari","us.zoom.xos"],"bypass_cidrs":["10.0.0.0/8"]}`)
	if rr := doF55Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF55Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF55Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF55Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF55Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Actor-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Actor-Id, got %d", rr.Code)
	}
}

func TestF55CRUDHMACIdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF55TestEnv(t, filepath.Join(t.TempDir(), "f55_crud.db"), nil)
	defer db.Close()

	tok := issueF55Token(t, guard, "tenant-a", "ops-1", "operator")

	if rr := doF55Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"profile_name":"bad-plat","platform":"chromeos","mode":"exclude","app_identifiers":["com.example.app"]}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid platform, got %d", rr.Code)
	}
	if rr := doF55Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"profile_name":"empty-apps","platform":"ios","mode":"include","app_identifiers":[]}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty app_identifiers, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"st-01","profile_name":"corp-laptop","platform":"macos","mode":"exclude","app_identifiers":["com.spotify.client","us.zoom.xos"],"bypass_cidrs":["192.168.10.0/24"]}`)
	rr := doF55Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f55-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created SplitTunnelRuleset
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created ruleset: %v", err)
	}
	if !svc.VerifyRulesetSignature(created) {
		t.Fatalf("expected valid HMAC-SHA256 ruleset signature")
	}

	rr = doF55Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f55-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"st-02","profile_name":"other","platform":"android","mode":"include","app_identifiers":["com.slack"]}`)
	if rr := doF55Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f55-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	if rr := doF55Req(mux, http.MethodGet, AliasRoute+"/st-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF55Req(mux, http.MethodPatch, CanonicalRoute+"/st-01", tok, []byte(`{"version":1,"app_identifiers":["com.spotify.client","us.zoom.xos","com.tinyspeck.slackmacgap"]}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF55Req(mux, http.MethodPatch, CanonicalRoute+"/st-01", tok, []byte(`{"version":1,"app_identifiers":["stale.app"]}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	if rr := doF55Req(mux, http.MethodDelete, CanonicalRoute+"/st-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF55Req(mux, http.MethodGet, CanonicalRoute+"/st-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF55Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF55IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	pushSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer pushSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f55_persist.db")
	_, mux, guard, db := newF55TestEnv(t, dbPath, nil)
	tokA := issueF55Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF55Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"profile_name":"ssrf","platform":"windows","mode":"exclude","app_identifiers":["teams.exe"],"sync_push_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF55Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":              "st-persist",
		"profile_name":    "persist-mobile",
		"platform":        PlatformAndroid,
		"mode":            ModeInclude,
		"app_identifiers": []string{"com.company.vpnapp", "com.slack"},
		"bypass_cidrs":    []string{"10.20.0.0/16"},
		"sync_push_url":   pushSrv.URL + "/push",
	})
	if rr := doF55Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF55Req(mux, http.MethodGet, CanonicalRoute+"/st-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF55Req(mux, http.MethodPost, CanonicalRoute+"/st-persist/sync", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded sync, got %d", rr.Code)
	}
	var sr syncResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &sr); err != nil {
		t.Fatalf("unmarshal sync response: %v", err)
	}
	if !sr.DegradedFallbackUsed || sr.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, sr)
	}

	_ = db.Close()
	_, mux2, guard2, db2 := newF55TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF55Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF55Req(mux2, http.MethodGet, CanonicalRoute+"/st-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded SplitTunnelRuleset
	if err := json.Unmarshal(rr.Body.Bytes(), &reloaded); err != nil {
		t.Fatalf("unmarshal reloaded ruleset: %v", err)
	}
	if !reloaded.DegradedFallbackUsed || reloaded.LastSyncCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF55TestEnv(t, filepath.Join(t.TempDir(), "f55_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF55Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF55Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF55Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF55Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
