package f44_device_posture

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

func newF44TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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

func issueF44Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF44Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF44AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF44TestEnv(t, filepath.Join(t.TempDir(), "f44_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"edr_provider":"crowdstrike","tpm_attested":true,"disk_encrypted":true,"edr_endpoint_url":"https://edr.example.com/attest"}`)
	if rr := doF44Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF44Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF44Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF44Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF44Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Tenant-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Tenant-Id, got %d", rr.Code)
	}
}

func TestF44CRUDEd25519IdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF44TestEnv(t, filepath.Join(t.TempDir(), "f44_crud.db"), nil)
	defer db.Close()

	tok := issueF44Token(t, guard, "tenant-a", "ops-1", "operator")
	createBody := []byte(`{"id":"pos-01","edr_provider":"sentinelone","tpm_attested":true,"disk_encrypted":true,"posture_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","edr_endpoint_url":"https://edr.example.com/attest"}`)

	rr := doF44Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f44-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d cc=%q body=%s", rr.Code, rr.Header().Get("Cache-Control"), rr.Body.String())
	}
	var created DevicePostureRecord
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created: %v", err)
	}
	if created.GateState != GateCompliant {
		t.Fatalf("expected compliant gate_state, got %s", created.GateState)
	}
	if !svc.VerifyVerdictSignature(created) {
		t.Fatalf("expected valid Ed25519 verdict signature")
	}

	// Idempotency replay & payload mismatch
	rr = doF44Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f44-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"pos-02","edr_provider":"osquery","tpm_attested":false,"disk_encrypted":true}`)
	rr = doF44Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f44-1"})
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	// Alias route GET + optimistic lock PATCH
	if rr := doF44Req(mux, http.MethodGet, AliasRoute+"/pos-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF44Req(mux, http.MethodPatch, CanonicalRoute+"/pos-01", tok, []byte(`{"version":1,"gate_state":"grace_warn"}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d: %s", rr.Code, rr.Body.String())
	}
	if rr := doF44Req(mux, http.MethodPatch, CanonicalRoute+"/pos-01", tok, []byte(`{"version":1,"gate_state":"quarantined"}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	// Soft-delete non-resurrection
	if rr := doF44Req(mux, http.MethodDelete, CanonicalRoute+"/pos-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF44Req(mux, http.MethodGet, CanonicalRoute+"/pos-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF44Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF44IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	edrSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer edrSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f44_persist.db")
	_, mux, guard, db := newF44TestEnv(t, dbPath, nil)
	tokA := issueF44Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF44Token(t, guard, "tenant-b", "admin-b", "admin")

	// SSRF metadata block
	ssrf := []byte(`{"edr_provider":"crowdstrike","tpm_attested":true,"disk_encrypted":true,"edr_endpoint_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF44Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":               "pos-persist",
		"edr_provider":     "crowdstrike",
		"tpm_attested":     true,
		"disk_encrypted":   true,
		"edr_endpoint_url": edrSrv.URL + "/attest",
	})
	if rr := doF44Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rr.Code, rr.Body.String())
	}

	// Cross-tenant IDOR
	if rr := doF44Req(mux, http.MethodGet, CanonicalRoute+"/pos-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	// Evaluate degraded fallback -> grace_warn
	rr := doF44Req(mux, http.MethodPost, CanonicalRoute+"/pos-persist/evaluate", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded evaluate, got %d", rr.Code)
	}
	var er evaluateResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &er)
	if !er.DegradedFallbackUsed || er.FallbackCode != ErrCodeProviderUnavailable || er.GateState != GateGraceWarn || er.GracePeriodUntil == nil {
		t.Fatalf("expected degraded grace_warn fallback %s, got %+v", ErrCodeProviderUnavailable, er)
	}

	// Reopen bbolt persistence check
	_ = db.Close()
	_, mux2, guard2, db2 := newF44TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF44Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF44Req(mux2, http.MethodGet, CanonicalRoute+"/pos-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded DevicePostureRecord
	_ = json.Unmarshal(rr.Body.Bytes(), &reloaded)
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable || reloaded.GateState != GateGraceWarn {
		t.Fatalf("expected persisted degraded grace_warn state, got %+v", reloaded)
	}

	// Rate limit 429
	_, rlMux, rlGuard, rlDB := newF44TestEnv(t, filepath.Join(t.TempDir(), "f44_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF44Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF44Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF44Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF44Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
