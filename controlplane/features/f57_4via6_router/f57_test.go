package f57_4via6_router

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.etcd.io/bbolt"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
)

func newF57TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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

func issueF57Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF57Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF57AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF57TestEnv(t, filepath.Join(t.TempDir(), "f57_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"site_name":"vpc-a","site_id":7,"ipv4_cidr":"10.0.0.0/16"}`)
	if rr := doF57Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF57Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF57Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF57Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF57Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Tenant-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Tenant-Id, got %d", rr.Code)
	}
}

func TestF57CRUDTranslationHMACIdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF57TestEnv(t, filepath.Join(t.TempDir(), "f57_crud.db"), nil)
	defer db.Close()

	tok := issueF57Token(t, guard, "tenant-a", "ops-1", "operator")

	if rr := doF57Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"site_name":"bad","site_id":0,"ipv4_cidr":"10.0.0.0/16"}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid site_id, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"rt-01","site_name":"aws-us-east","site_id":42,"ipv4_cidr":"10.0.0.0/16"}`)
	rr := doF57Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f57-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created FourViaSixRoute
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	if !strings.HasPrefix(created.TranslatedIPv6Prefix, "fd7a:115c:a1e0:b1a:0:2a:") || !strings.HasSuffix(created.TranslatedIPv6Prefix, "/112") {
		t.Fatalf("unexpected 4via6 translation: %s", created.TranslatedIPv6Prefix)
	}
	if !svc.VerifyRouteSignature(created) {
		t.Fatalf("expected valid HMAC-SHA256 route signature")
	}

	rr = doF57Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f57-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"rt-02","site_name":"other","site_id":99,"ipv4_cidr":"10.1.0.0/16"}`)
	if rr := doF57Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f57-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	if rr := doF57Req(mux, http.MethodGet, AliasRoute+"/rt-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF57Req(mux, http.MethodPatch, CanonicalRoute+"/rt-01", tok, []byte(`{"version":1,"site_name":"aws-us-east-prod"}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF57Req(mux, http.MethodPatch, CanonicalRoute+"/rt-01", tok, []byte(`{"version":1,"site_name":"stale"}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	if rr := doF57Req(mux, http.MethodDelete, CanonicalRoute+"/rt-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF57Req(mux, http.MethodGet, CanonicalRoute+"/rt-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF57Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF57IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer probeSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f57_persist.db")
	_, mux, guard, db := newF57TestEnv(t, dbPath, nil)
	tokA := issueF57Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF57Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"site_name":"ssrf","site_id":5,"ipv4_cidr":"10.0.0.0/24","health_probe_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF57Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":               "rt-persist",
		"site_name":        "persist-site",
		"site_id":          10,
		"ipv4_cidr":        "192.168.1.0/24",
		"health_probe_url": probeSrv.URL + "/health",
	})
	if rr := doF57Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF57Req(mux, http.MethodGet, CanonicalRoute+"/rt-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF57Req(mux, http.MethodPost, CanonicalRoute+"/rt-persist/probe", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded probe, got %d", rr.Code)
	}
	var pr probeResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &pr)
	if !pr.DegradedFallbackUsed || pr.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, pr)
	}

	_ = db.Close()
	_, mux2, guard2, db2 := newF57TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF57Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF57Req(mux2, http.MethodGet, CanonicalRoute+"/rt-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded FourViaSixRoute
	_ = json.Unmarshal(rr.Body.Bytes(), &reloaded)
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF57TestEnv(t, filepath.Join(t.TempDir(), "f57_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF57Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF57Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF57Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF57Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
