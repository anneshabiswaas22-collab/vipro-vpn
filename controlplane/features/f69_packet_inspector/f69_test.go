package f69_packet_inspector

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

func newF69TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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

func issueF69Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF69Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF69AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF69TestEnv(t, filepath.Join(t.TempDir(), "f69_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"session_name":"edge-cap-1","capture_filter":"wireguard","sample_rate_pct":25,"ring_buffer_mb":64}`)
	if rr := doF69Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF69Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF69Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF69Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF69Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Tenant-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Tenant-Id, got %d", rr.Code)
	}
}

func TestF69CRUDHMACIdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF69TestEnv(t, filepath.Join(t.TempDir(), "f69_crud.db"), nil)
	defer db.Close()

	tok := issueF69Token(t, guard, "tenant-a", "ops-1", "operator")

	if rr := doF69Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"session_name":"bad","capture_filter":"invalid","sample_rate_pct":50,"ring_buffer_mb":64}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid capture_filter, got %d", rr.Code)
	}
	if rr := doF69Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"session_name":"bad-rate","capture_filter":"dns","sample_rate_pct":101,"ring_buffer_mb":64}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid sample_rate_pct, got %d", rr.Code)
	}
	if rr := doF69Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"session_name":"bad-buf","capture_filter":"blocked","sample_rate_pct":10,"ring_buffer_mb":1024}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid ring_buffer_mb, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"sess-01","session_name":"prod-wg-inspect","capture_filter":"wireguard","sample_rate_pct":50,"ring_buffer_mb":128}`)
	rr := doF69Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f69-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created PacketInspectorSession
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created session: %v", err)
	}
	if created.CaptureFilter != "wireguard" || created.SampleRatePct != 50 || created.RingBufferMB != 128 {
		t.Fatalf("unexpected created session fields: %+v", created)
	}
	if !svc.VerifySessionSignature(created) {
		t.Fatalf("expected valid HMAC-SHA256 session signature")
	}

	tampered := created
	tampered.RingBufferMB = 256
	if svc.VerifySessionSignature(tampered) {
		t.Fatalf("expected tampered session signature verification to fail")
	}

	rr = doF69Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f69-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"sess-02","session_name":"other","capture_filter":"dns","sample_rate_pct":10,"ring_buffer_mb":32}`)
	if rr := doF69Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f69-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	if rr := doF69Req(mux, http.MethodGet, AliasRoute+"/sess-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF69Req(mux, http.MethodPatch, CanonicalRoute+"/sess-01", tok, []byte(`{"version":1,"session_name":"prod-wg-inspect-v2","capture_filter":"all","sample_rate_pct":75}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF69Req(mux, http.MethodPatch, CanonicalRoute+"/sess-01", tok, []byte(`{"version":1,"session_name":"stale"}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	if rr := doF69Req(mux, http.MethodDelete, CanonicalRoute+"/sess-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF69Req(mux, http.MethodGet, CanonicalRoute+"/sess-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF69Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF69IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer probeSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f69_persist.db")
	_, mux, guard, db := newF69TestEnv(t, dbPath, nil)
	tokA := issueF69Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF69Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"session_name":"ssrf","capture_filter":"all","sample_rate_pct":10,"ring_buffer_mb":32,"collector_probe_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF69Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":                  "sess-persist",
		"session_name":        "persist-flow-inspector",
		"capture_filter":      "blocked",
		"sample_rate_pct":     20,
		"ring_buffer_mb":      256,
		"collector_probe_url": probeSrv.URL + "/health",
	})
	if rr := doF69Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF69Req(mux, http.MethodGet, CanonicalRoute+"/sess-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF69Req(mux, http.MethodPost, CanonicalRoute+"/sess-persist/probe", tokA, nil, nil)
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
	_, mux2, guard2, db2 := newF69TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF69Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF69Req(mux2, http.MethodGet, CanonicalRoute+"/sess-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded PacketInspectorSession
	if err := json.Unmarshal(rr.Body.Bytes(), &reloaded); err != nil {
		t.Fatalf("unmarshal reloaded session: %v", err)
	}
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF69TestEnv(t, filepath.Join(t.TempDir(), "f69_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF69Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF69Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF69Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF69Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
