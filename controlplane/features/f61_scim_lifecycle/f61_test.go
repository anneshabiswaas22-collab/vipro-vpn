package f61_scim_lifecycle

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

func newF61TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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
		EncryptionKey:        []byte("11223344556677889900aabbccddeeff"),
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

func issueF61Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF61Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF61AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF61TestEnv(t, filepath.Join(t.TempDir(), "f61_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"connector_name":"okta-scim","idp_protocol":"scim2","sync_interval_mins":15,"scim_bearer":"scim-tok"}`)
	if rr := doF61Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF61Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF61Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF61Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF61Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Actor-Roles": "admin"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Actor-Roles, got %d", rr.Code)
	}
}

func TestF61CRUDAESGCMHMACIdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF61TestEnv(t, filepath.Join(t.TempDir(), "f61_crud.db"), nil)
	defer db.Close()

	tok := issueF61Token(t, guard, "tenant-a", "ops-1", "operator")

	if rr := doF61Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"connector_name":"bad","idp_protocol":"ldap","sync_interval_mins":10,"scim_bearer":"t"}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid protocol, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"scim-01","connector_name":"entra-scim2","idp_protocol":"scim2","sync_interval_mins":10,"scim_bearer":"entra-secret-token"}`)
	rr := doF61Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f61-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created SCIMConnector
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	if !svc.VerifySyncSignature(created) {
		t.Fatalf("expected valid HMAC-SHA256 sync signature")
	}
	plain, err := svc.DecryptSCIMBearer(created)
	if err != nil || plain != "entra-secret-token" {
		t.Fatalf("expected decrypted scim bearer match, got %q err=%v", plain, err)
	}

	rr = doF61Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f61-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"scim-02","connector_name":"other","idp_protocol":"oidc","sync_interval_mins":30,"scim_bearer":"t2"}`)
	if rr := doF61Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f61-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	if rr := doF61Req(mux, http.MethodGet, AliasRoute+"/scim-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF61Req(mux, http.MethodPatch, CanonicalRoute+"/scim-01", tok, []byte(`{"version":1,"sync_interval_mins":5}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF61Req(mux, http.MethodPatch, CanonicalRoute+"/scim-01", tok, []byte(`{"version":1,"sync_interval_mins":60}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	if rr := doF61Req(mux, http.MethodDelete, CanonicalRoute+"/scim-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF61Req(mux, http.MethodGet, CanonicalRoute+"/scim-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF61Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF61IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	idpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer idpSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f61_persist.db")
	_, mux, guard, db := newF61TestEnv(t, dbPath, nil)
	tokA := issueF61Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF61Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"connector_name":"ssrf","idp_protocol":"scim2","sync_interval_mins":15,"scim_bearer":"t","idp_sync_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF61Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":                 "scim-persist",
		"connector_name":     "persist-scim",
		"idp_protocol":       ProtoSCIM2,
		"sync_interval_mins": 15,
		"scim_bearer":        "persist-secret",
		"idp_sync_url":       idpSrv.URL + "/scim/v2/Users",
	})
	if rr := doF61Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF61Req(mux, http.MethodGet, CanonicalRoute+"/scim-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF61Req(mux, http.MethodPost, CanonicalRoute+"/scim-persist/sync", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded sync, got %d", rr.Code)
	}
	var sr syncResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &sr)
	if !sr.DegradedFallbackUsed || sr.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, sr)
	}

	_ = db.Close()
	_, mux2, guard2, db2 := newF61TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF61Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF61Req(mux2, http.MethodGet, CanonicalRoute+"/scim-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded SCIMConnector
	_ = json.Unmarshal(rr.Body.Bytes(), &reloaded)
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF61TestEnv(t, filepath.Join(t.TempDir(), "f61_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF61Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF61Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF61Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF61Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
