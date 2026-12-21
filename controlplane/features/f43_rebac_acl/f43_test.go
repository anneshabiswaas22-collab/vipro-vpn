package f43_rebac_acl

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

func newF43TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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

func issueF43Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF43Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF43AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF43TestEnv(t, filepath.Join(t.TempDir(), "f43_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"policy_name":"eng-prod-ssh","subject_group":"oidc:sre-team","relation":"member","target_cidrs":["10.20.0.0/16"],"zed_token":"zed-1001","action":"allow"}`)
	if rr := doF43Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF43Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF43Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF43Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF43Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Actor-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Actor-Id, got %d", rr.Code)
	}
}

func TestF43CRUDHMACIdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF43TestEnv(t, filepath.Join(t.TempDir(), "f43_crud.db"), nil)
	defer db.Close()

	tok := issueF43Token(t, guard, "tenant-a", "ops-1", "operator")

	// Invalid action / CIDR -> 400
	badBody := []byte(`{"policy_name":"bad","subject_group":"oidc:dev","relation":"member","target_cidrs":["not-a-cidr"],"zed_token":"zed-1","action":"allow"}`)
	if rr := doF43Req(mux, http.MethodPost, CanonicalRoute, tok, badBody, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid CIDR, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"acl-01","policy_name":"sre-prod-access","subject_group":"oidc:sre","relation":"can_ssh","target_cidrs":["10.10.0.0/16","10.11.0.0/24"],"zed_token":"zed-v1","action":"allow","tuples":[{"subject_group":"oidc:contractors","relation":"restricted","target_cidrs":["10.10.99.0/24"],"zed_token":"zed-v1","action":"deny"}]}`)
	rr := doF43Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f43-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created DynamicACLPolicy
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created: %v", err)
	}
	if len(created.CompiledRules) != 3 {
		t.Fatalf("expected 3 compiled WG ACL rules, got %d", len(created.CompiledRules))
	}
	if !svc.VerifySnapshotSignature(created) {
		t.Fatalf("expected valid HMAC-SHA256 snapshot signature")
	}
	tampered := created
	tampered.ZedToken = "zed-tampered"
	if svc.VerifySnapshotSignature(tampered) {
		t.Fatalf("expected tampered snapshot signature verification to fail")
	}

	// Idempotency replay & 409 mismatch
	rr = doF43Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f43-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"acl-02","policy_name":"other","subject_group":"oidc:ops","relation":"member","target_cidrs":["10.20.0.0/16"],"zed_token":"zed-v2","action":"deny"}`)
	rr = doF43Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f43-1"})
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	// Alias route GET + optimistic lock PATCH
	if rr := doF43Req(mux, http.MethodGet, AliasRoute+"/acl-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF43Req(mux, http.MethodPatch, CanonicalRoute+"/acl-01", tok, []byte(`{"version":1,"zed_token":"zed-v2"}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF43Req(mux, http.MethodPatch, CanonicalRoute+"/acl-01", tok, []byte(`{"version":1,"zed_token":"zed-v3"}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	// Soft-delete non-resurrection
	if rr := doF43Req(mux, http.MethodDelete, CanonicalRoute+"/acl-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF43Req(mux, http.MethodGet, CanonicalRoute+"/acl-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF43Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF43IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	authzedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer authzedSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f43_persist.db")
	_, mux, guard, db := newF43TestEnv(t, dbPath, nil)
	tokA := issueF43Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF43Token(t, guard, "tenant-b", "admin-b", "admin")

	// SSRF metadata block
	ssrf := []byte(`{"policy_name":"ssrf","subject_group":"oidc:sre","relation":"member","target_cidrs":["10.30.0.0/16"],"zed_token":"zed-ssrf","action":"allow","authzed_probe_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF43Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":                "acl-persist",
		"policy_name":       "persist-rebac",
		"subject_group":     "oidc:platform",
		"relation":          "admin",
		"target_cidrs":      []string{"10.40.0.0/16"},
		"zed_token":         "zed-persist-1",
		"action":            "allow",
		"authzed_probe_url": authzedSrv.URL + "/v1/permissions/check",
	})
	if rr := doF43Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rr.Code, rr.Body.String())
	}

	// Cross-tenant IDOR
	if rr := doF43Req(mux, http.MethodGet, CanonicalRoute+"/acl-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	// Sync degraded fallback preserves cached compiled rules
	rr := doF43Req(mux, http.MethodPost, CanonicalRoute+"/acl-persist/sync", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded sync, got %d", rr.Code)
	}
	var sr syncResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &sr); err != nil {
		t.Fatalf("decode sync response: %v", err)
	}
	if !sr.DegradedFallbackUsed || sr.FallbackCode != ErrCodeProviderUnavailable || sr.SyncState != SyncStateDegraded {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, sr)
	}
	if len(sr.CompiledRules) != 1 {
		t.Fatalf("expected cached compiled rule retained on degraded fallback, got %d", len(sr.CompiledRules))
	}

	// Reopen bbolt persistence check
	_ = db.Close()
	svc2, mux2, guard2, db2 := newF43TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF43Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF43Req(mux2, http.MethodGet, CanonicalRoute+"/acl-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded DynamicACLPolicy
	if err := json.Unmarshal(rr.Body.Bytes(), &reloaded); err != nil {
		t.Fatalf("decode reloaded: %v", err)
	}
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}
	if !svc2.VerifySnapshotSignature(reloaded) {
		t.Fatalf("expected valid HMAC snapshot signature after bbolt reopen")
	}

	// Rate limit 429
	_, rlMux, rlGuard, rlDB := newF43TestEnv(t, filepath.Join(t.TempDir(), "f43_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF43Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF43Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF43Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF43Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
