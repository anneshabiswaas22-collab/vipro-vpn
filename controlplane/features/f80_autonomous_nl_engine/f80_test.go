package f80_autonomous_nl_engine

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

func newF80TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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

func issueF80Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF80Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF80AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF80TestEnv(t, filepath.Join(t.TempDir(), "f80_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"workflow_name":"auto-reroute","execution_mode":"approval_gated","max_blast_radius":10}`)
	if rr := doF80Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF80Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF80Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF80Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF80Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Actor-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Actor-Id, got %d", rr.Code)
	}
}

func TestF80CRUDLedgerBlastRadiusHMACIdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF80TestEnv(t, filepath.Join(t.TempDir(), "f80_crud.db"), nil)
	defer db.Close()

	tok := issueF80Token(t, guard, "tenant-a", "ops-1", "operator")

	if rr := doF80Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"workflow_name":"bad","execution_mode":"unbounded_yolo","max_blast_radius":5}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid mode, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"nle-01","workflow_name":"eu-failover-copilot","execution_mode":"approval_gated","max_blast_radius":15}`)
	rr := doF80Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f80-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created AutonomousNLWorkflow
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	if !svc.VerifyWorkflowSignature(created) {
		t.Fatalf("expected valid HMAC-SHA256 workflow signature")
	}

	rr = doF80Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f80-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"nle-02","workflow_name":"other","execution_mode":"plan_only","max_blast_radius":5}`)
	if rr := doF80Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f80-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	if rr := doF80Req(mux, http.MethodPost, CanonicalRoute+"/nle-01/execute", tok, []byte(`{"nl_prompt":"quarantine congested eu exit","affected_nodes":5}`), nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201 on bounded execute, got %d body=%s", rr.Code, rr.Body.String())
	}
	if rr := doF80Req(mux, http.MethodPost, CanonicalRoute+"/nle-01/execute", tok, []byte(`{"nl_prompt":"reroute entire global fleet","affected_nodes":50}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on blast radius exceeded, got %d", rr.Code)
	}

	if rr := doF80Req(mux, http.MethodGet, AliasRoute+"/nle-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF80Req(mux, http.MethodPatch, CanonicalRoute+"/nle-01", tok, []byte(`{"version":2,"execution_mode":"policy_bounded_auto"}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v2, got %d", rr.Code)
	}
	if rr := doF80Req(mux, http.MethodPatch, CanonicalRoute+"/nle-01", tok, []byte(`{"version":1,"execution_mode":"plan_only"}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	if rr := doF80Req(mux, http.MethodDelete, CanonicalRoute+"/nle-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF80Req(mux, http.MethodGet, CanonicalRoute+"/nle-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF80Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF80IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer probeSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f80_persist.db")
	_, mux, guard, db := newF80TestEnv(t, dbPath, nil)
	tokA := issueF80Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF80Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"workflow_name":"ssrf","execution_mode":"plan_only","max_blast_radius":5,"orchestrator_probe_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF80Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":                     "nle-persist",
		"workflow_name":          "persist-nl",
		"execution_mode":         "approval_gated",
		"max_blast_radius":       20,
		"orchestrator_probe_url": probeSrv.URL + "/healthz",
	})
	if rr := doF80Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF80Req(mux, http.MethodGet, CanonicalRoute+"/nle-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF80Req(mux, http.MethodPost, CanonicalRoute+"/nle-persist/probe", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded probe, got %d", rr.Code)
	}
	var pr probeResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &pr)
	if !pr.DegradedFallbackUsed || pr.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, pr)
	}

	_ = db.Close()
	_, mux2, guard2, db2 := newF80TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF80Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF80Req(mux2, http.MethodGet, CanonicalRoute+"/nle-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded AutonomousNLWorkflow
	_ = json.Unmarshal(rr.Body.Bytes(), &reloaded)
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF80TestEnv(t, filepath.Join(t.TempDir(), "f80_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF80Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF80Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF80Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF80Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
