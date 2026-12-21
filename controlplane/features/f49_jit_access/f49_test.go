package f49_jit_access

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

func newF49TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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

func issueF49Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF49Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF49AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF49TestEnv(t, filepath.Join(t.TempDir(), "f49_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"target_resource":"prod-k8s-admin","justification":"incident triage INC-101","ttl_minutes":30,"escalation_approvers":["sec-lead@acme.io"]}`)
	if rr := doF49Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF49Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF49Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF49Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF49Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Actor-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Actor-Id, got %d", rr.Code)
	}
}

func TestF49CRUDHMACLedgerIdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF49TestEnv(t, filepath.Join(t.TempDir(), "f49_crud.db"), nil)
	defer db.Close()

	tok := issueF49Token(t, guard, "tenant-a", "ops-1", "operator")

	// TTL out of range (5..480) -> 400
	badTTL := []byte(`{"target_resource":"prod-db","justification":"emergency fix","ttl_minutes":2,"escalation_approvers":["oncall@acme.io"]}`)
	if rr := doF49Req(mux, http.MethodPost, CanonicalRoute, tok, badTTL, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for ttl_minutes < 5, got %d", rr.Code)
	}
	tooLongTTL := []byte(`{"target_resource":"prod-db","justification":"emergency fix","ttl_minutes":500,"escalation_approvers":["oncall@acme.io"]}`)
	if rr := doF49Req(mux, http.MethodPost, CanonicalRoute, tok, tooLongTTL, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for ttl_minutes > 480, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"jit-01","target_resource":"prod-bastion-eu","justification":"rotate TLS certs","ttl_minutes":60,"escalation_approvers":["sre-lead@acme.io","ciso@acme.io"],"grant_state":"pending"}`)
	rr := doF49Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f49-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created JITAccessGrant
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	if !svc.VerifyLedgerSignature(created) {
		t.Fatalf("expected valid HMAC-SHA256 ledger signature")
	}
	tampered := created
	tampered.GrantState = StateApproved
	if svc.VerifyLedgerSignature(tampered) {
		t.Fatalf("expected HMAC-SHA256 ledger verification to fail on tampered grant_state")
	}

	rr = doF49Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f49-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"jit-02","target_resource":"other-res","justification":"different","ttl_minutes":30,"escalation_approvers":["other@acme.io"]}`)
	if rr := doF49Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f49-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	if rr := doF49Req(mux, http.MethodGet, AliasRoute+"/jit-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF49Req(mux, http.MethodPatch, CanonicalRoute+"/jit-01", tok, []byte(`{"version":1,"grant_state":"approved"}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF49Req(mux, http.MethodPatch, CanonicalRoute+"/jit-01", tok, []byte(`{"version":1,"grant_state":"expired"}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	if rr := doF49Req(mux, http.MethodDelete, CanonicalRoute+"/jit-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF49Req(mux, http.MethodGet, CanonicalRoute+"/jit-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF49Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF49IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer hookSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f49_persist.db")
	_, mux, guard, db := newF49TestEnv(t, dbPath, nil)
	tokA := issueF49Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF49Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"target_resource":"prod-db","justification":"ssrf probe","ttl_minutes":15,"escalation_approvers":["sec@acme.io"],"approval_webhook_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF49Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":                   "jit-persist",
		"target_resource":      "prod-rds-primary",
		"justification":        "schema migration window",
		"ttl_minutes":          45,
		"escalation_approvers": []string{"dba-lead@acme.io"},
		"approval_webhook_url": hookSrv.URL + "/slack/approve",
	})
	if rr := doF49Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF49Req(mux, http.MethodGet, CanonicalRoute+"/jit-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF49Req(mux, http.MethodPost, CanonicalRoute+"/jit-persist/dispatch", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded dispatch, got %d", rr.Code)
	}
	var dr dispatchResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &dr)
	if !dr.DegradedFallbackUsed || dr.FallbackCode != ErrCodeProviderUnavailable || dr.EventType != CloudEventType {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, dr)
	}

	_ = db.Close()
	_, mux2, guard2, db2 := newF49TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF49Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF49Req(mux2, http.MethodGet, CanonicalRoute+"/jit-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded JITAccessGrant
	_ = json.Unmarshal(rr.Body.Bytes(), &reloaded)
	if !reloaded.DegradedFallbackUsed || reloaded.LastDispatchCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded fallback state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF49TestEnv(t, filepath.Join(t.TempDir(), "f49_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF49Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF49Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF49Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF49Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
