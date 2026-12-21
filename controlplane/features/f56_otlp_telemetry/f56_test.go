package f56_otlp_telemetry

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

func newF56TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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

func issueF56Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF56Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF56AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF56TestEnv(t, filepath.Join(t.TempDir(), "f56_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"collector_name":"otlp-eu","protocol":"grpc","sampling_rate":0.25}`)
	if rr := doF56Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF56Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF56Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF56Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF56Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Actor-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Actor-Id, got %d", rr.Code)
	}
}

func TestF56CRUDHMACIdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF56TestEnv(t, filepath.Join(t.TempDir(), "f56_crud.db"), nil)
	defer db.Close()

	tok := issueF56Token(t, guard, "tenant-a", "ops-1", "operator")

	if rr := doF56Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"collector_name":"bad","protocol":"grpc","sampling_rate":2.5}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid sampling rate, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"otlp-01","collector_name":"siem-collector-eu","protocol":"grpc","sampling_rate":0.5}`)
	rr := doF56Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f56-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created OTLPCollectorConfig
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	if !svc.VerifyConfigSignature(created) {
		t.Fatalf("expected valid HMAC-SHA256 config signature")
	}

	rr = doF56Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f56-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"otlp-02","collector_name":"other","protocol":"http","sampling_rate":0.1}`)
	if rr := doF56Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f56-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	if rr := doF56Req(mux, http.MethodGet, AliasRoute+"/otlp-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF56Req(mux, http.MethodPatch, CanonicalRoute+"/otlp-01", tok, []byte(`{"version":1,"sampling_rate":0.75}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF56Req(mux, http.MethodPatch, CanonicalRoute+"/otlp-01", tok, []byte(`{"version":1,"sampling_rate":0.9}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	if rr := doF56Req(mux, http.MethodDelete, CanonicalRoute+"/otlp-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF56Req(mux, http.MethodGet, CanonicalRoute+"/otlp-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF56Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF56IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	otlpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer otlpSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f56_persist.db")
	_, mux, guard, db := newF56TestEnv(t, dbPath, nil)
	tokA := issueF56Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF56Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"collector_name":"ssrf","protocol":"http","sampling_rate":0.5,"otlp_collector_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF56Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":                 "otlp-persist",
		"collector_name":     "persist-otlp",
		"protocol":           ProtoHTTP,
		"sampling_rate":      0.25,
		"otlp_collector_url": otlpSrv.URL + "/v1/traces",
	})
	if rr := doF56Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF56Req(mux, http.MethodGet, CanonicalRoute+"/otlp-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF56Req(mux, http.MethodPost, CanonicalRoute+"/otlp-persist/flush", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded flush, got %d", rr.Code)
	}
	var fr flushResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &fr)
	if !fr.DegradedFallbackUsed || fr.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, fr)
	}

	_ = db.Close()
	_, mux2, guard2, db2 := newF56TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF56Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF56Req(mux2, http.MethodGet, CanonicalRoute+"/otlp-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded OTLPCollectorConfig
	_ = json.Unmarshal(rr.Body.Bytes(), &reloaded)
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF56TestEnv(t, filepath.Join(t.TempDir(), "f56_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF56Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF56Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF56Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF56Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
