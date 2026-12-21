package f73_magicdns_discovery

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

func newF73TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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

func issueF73Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF73Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF73AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF73TestEnv(t, filepath.Join(t.TempDir(), "f73_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"service_name":"api-gateway","zone_suffix":"mesh.internal","record_type":"A","ttl_seconds":60}`)
	if rr := doF73Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF73Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF73Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF73Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF73Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Tenant-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Tenant-Id, got %d", rr.Code)
	}
}

func TestF73CRUDHMACIdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF73TestEnv(t, filepath.Join(t.TempDir(), "f73_crud.db"), nil)
	defer db.Close()

	tok := issueF73Token(t, guard, "tenant-a", "ops-1", "operator")

	if rr := doF73Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"service_name":"bad","zone_suffix":"public.invalid","record_type":"A","ttl_seconds":60}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid zone_suffix, got %d", rr.Code)
	}
	if rr := doF73Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"service_name":"bad-type","zone_suffix":"mesh.internal","record_type":"MX","ttl_seconds":60}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid record_type, got %d", rr.Code)
	}
	if rr := doF73Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"service_name":"bad-ttl","zone_suffix":"corp.local","record_type":"SRV","ttl_seconds":5}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for ttl_seconds below range, got %d", rr.Code)
	}
	if rr := doF73Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"service_name":"bad-ttl-hi","zone_suffix":"svc.vpn","record_type":"TXT","ttl_seconds":90000}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for ttl_seconds above range, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"dns-01","service_name":"auth-svc","zone_suffix":"mesh.internal","record_type":"AAAA","ttl_seconds":120}`)
	rr := doF73Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f73-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created MagicDNSRecord
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created record: %v", err)
	}
	if created.ZoneSuffix != "mesh.internal" || created.RecordType != "AAAA" || created.TTLSeconds != 120 {
		t.Fatalf("unexpected created record fields: %+v", created)
	}
	if !svc.VerifyZoneSignature(created) {
		t.Fatalf("expected valid HMAC-SHA256 zone signature")
	}

	tampered := created
	tampered.TTLSeconds = 300
	if svc.VerifyZoneSignature(tampered) {
		t.Fatalf("expected tampered zone signature verification to fail")
	}

	rr = doF73Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f73-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"dns-02","service_name":"billing-svc","zone_suffix":"corp.local","record_type":"SRV","ttl_seconds":60}`)
	if rr := doF73Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f73-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	if rr := doF73Req(mux, http.MethodGet, AliasRoute+"/dns-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF73Req(mux, http.MethodPatch, CanonicalRoute+"/dns-01", tok, []byte(`{"version":1,"service_name":"auth-svc-v2","zone_suffix":"svc.vpn","record_type":"TXT","ttl_seconds":300}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF73Req(mux, http.MethodPatch, CanonicalRoute+"/dns-01", tok, []byte(`{"version":1,"service_name":"stale"}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	if rr := doF73Req(mux, http.MethodDelete, CanonicalRoute+"/dns-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF73Req(mux, http.MethodGet, CanonicalRoute+"/dns-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF73Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF73IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer probeSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f73_persist.db")
	_, mux, guard, db := newF73TestEnv(t, dbPath, nil)
	tokA := issueF73Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF73Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"service_name":"ssrf","zone_suffix":"mesh.internal","record_type":"A","ttl_seconds":60,"resolver_probe_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF73Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":                 "dns-persist",
		"service_name":       "persist-discovery",
		"zone_suffix":        "corp.local",
		"record_type":        "SRV",
		"ttl_seconds":        90,
		"resolver_probe_url": probeSrv.URL + "/health",
	})
	if rr := doF73Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF73Req(mux, http.MethodGet, CanonicalRoute+"/dns-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF73Req(mux, http.MethodPost, CanonicalRoute+"/dns-persist/probe", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded probe, got %d", rr.Code)
	}
	var pr probeResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &pr); err != nil {
		t.Fatalf("unmarshal probe response: %v", err)
	}
	if !pr.DegradedFallbackUsed || pr.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, pr)
	}

	_ = db.Close()
	_, mux2, guard2, db2 := newF73TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF73Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF73Req(mux2, http.MethodGet, CanonicalRoute+"/dns-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded MagicDNSRecord
	if err := json.Unmarshal(rr.Body.Bytes(), &reloaded); err != nil {
		t.Fatalf("unmarshal reloaded record: %v", err)
	}
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF73TestEnv(t, filepath.Join(t.TempDir(), "f73_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF73Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF73Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF73Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF73Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
