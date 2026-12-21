package f51_doq_rpz_shield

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

func newF51TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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

func issueF51Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF51Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF51AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF51TestEnv(t, filepath.Join(t.TempDir(), "f51_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"policy_name":"rpz-strict","upstream_protocol":"doq","upstream_resolver":"quic://dns.quad9.net:853","blocked_categories":["ads","malware"]}`)
	if rr := doF51Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF51Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF51Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF51Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF51Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Actor-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Actor-Id, got %d", rr.Code)
	}
}

func TestF51CRUDHMACIdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF51TestEnv(t, filepath.Join(t.TempDir(), "f51_crud.db"), nil)
	defer db.Close()

	tok := issueF51Token(t, guard, "tenant-a", "ops-1", "operator")

	if rr := doF51Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"policy_name":"bad","upstream_protocol":"udp","upstream_resolver":"1.1.1.1"}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid protocol, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"rpz-01","policy_name":"corp-doq-rpz","upstream_protocol":"doq","upstream_resolver":"quic://dns.adguard.com:853","blocked_categories":["ads","trackers","phishing"],"allowlist_domains":["bank.example.com"]}`)
	rr := doF51Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f51-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created DNSShieldPolicy
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	if !svc.VerifyPolicySignature(created) {
		t.Fatalf("expected valid HMAC-SHA256 policy signature")
	}

	rr = doF51Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f51-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"rpz-02","policy_name":"other","upstream_protocol":"doh3","upstream_resolver":"https://dns.google/dns-query","blocked_categories":["malware"]}`)
	if rr := doF51Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f51-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	if rr := doF51Req(mux, http.MethodGet, AliasRoute+"/rpz-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF51Req(mux, http.MethodPatch, CanonicalRoute+"/rpz-01", tok, []byte(`{"version":1,"allowlist_domains":["bank.example.com","corp.internal"]}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF51Req(mux, http.MethodPatch, CanonicalRoute+"/rpz-01", tok, []byte(`{"version":1,"allowlist_domains":["stale.example.com"]}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	if rr := doF51Req(mux, http.MethodDelete, CanonicalRoute+"/rpz-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF51Req(mux, http.MethodGet, CanonicalRoute+"/rpz-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF51Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF51IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	scorerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer scorerSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f51_persist.db")
	_, mux, guard, db := newF51TestEnv(t, dbPath, nil)
	tokA := issueF51Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF51Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"policy_name":"ssrf","upstream_protocol":"doq","upstream_resolver":"quic://dns.quad9.net:853","blocked_categories":["ads"],"dga_scorer_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF51Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":                 "rpz-persist",
		"policy_name":        "persist-shield",
		"upstream_protocol":  ProtoDoH3,
		"upstream_resolver":  "https://cloudflare-dns.com/dns-query",
		"blocked_categories": []string{"ads", "malware"},
		"dga_scorer_url":     scorerSrv.URL + "/score",
	})
	if rr := doF51Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF51Req(mux, http.MethodGet, CanonicalRoute+"/rpz-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF51Req(mux, http.MethodPost, CanonicalRoute+"/rpz-persist/score", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded score, got %d", rr.Code)
	}
	var sr scoreResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &sr)
	if !sr.DegradedFallbackUsed || sr.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, sr)
	}

	_ = db.Close()
	_, mux2, guard2, db2 := newF51TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF51Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF51Req(mux2, http.MethodGet, CanonicalRoute+"/rpz-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded DNSShieldPolicy
	_ = json.Unmarshal(rr.Body.Bytes(), &reloaded)
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF51TestEnv(t, filepath.Join(t.TempDir(), "f51_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF51Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF51Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF51Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF51Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
