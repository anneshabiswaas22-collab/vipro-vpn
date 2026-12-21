package f68_secret_vault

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

func newF68TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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

func issueF68Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF68Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF68AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF68TestEnv(t, filepath.Join(t.TempDir(), "f68_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"secret_name":"mesh-psk","secret_scope":"mesh_config","rotation_days":30,"secret_payload":"super-secret-value"}`)
	if rr := doF68Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF68Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF68Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF68Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF68Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Actor-Roles": "admin"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Actor-Roles, got %d", rr.Code)
	}
}

func TestF68CRUDAESGCMHMACIdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF68TestEnv(t, filepath.Join(t.TempDir(), "f68_crud.db"), nil)
	defer db.Close()

	tok := issueF68Token(t, guard, "tenant-a", "ops-1", "operator")

	if rr := doF68Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"secret_name":"bad","secret_scope":"invalid_scope","rotation_days":30,"secret_payload":"x"}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid scope, got %d", rr.Code)
	}
	if rr := doF68Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"secret_name":"bad","secret_scope":"mesh_config","rotation_days":400,"secret_payload":"x"}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for rotation_days > 365, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"sec-01","secret_name":"prod-webhook","secret_scope":"webhook_key","rotation_days":90,"secret_payload":"whsec_live_12345"}`)
	rr := doF68Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f68-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created TeamSecretEntry
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	if !svc.VerifyVaultSignature(created) {
		t.Fatalf("expected valid HMAC-SHA256 vault signature")
	}
	plain, err := svc.DecryptSecretPayload(created)
	if err != nil || plain != "whsec_live_12345" {
		t.Fatalf("expected decrypted secret payload match, got %q err=%v", plain, err)
	}

	rr = doF68Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f68-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"sec-02","secret_name":"other","secret_scope":"dns_override","rotation_days":15,"secret_payload":"other-secret"}`)
	if rr := doF68Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f68-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	if rr := doF68Req(mux, http.MethodGet, AliasRoute+"/sec-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF68Req(mux, http.MethodPatch, CanonicalRoute+"/sec-01", tok, []byte(`{"version":1,"rotation_days":30}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF68Req(mux, http.MethodPatch, CanonicalRoute+"/sec-01", tok, []byte(`{"version":1,"rotation_days":60}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	if rr := doF68Req(mux, http.MethodDelete, CanonicalRoute+"/sec-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF68Req(mux, http.MethodGet, CanonicalRoute+"/sec-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF68Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF68IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	kmsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer kmsSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f68_persist.db")
	_, mux, guard, db := newF68TestEnv(t, dbPath, nil)
	tokA := issueF68Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF68Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"secret_name":"ssrf","secret_scope":"exit_credentials","rotation_days":30,"secret_payload":"p","kms_health_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF68Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":             "sec-persist",
		"secret_name":    "persist-exit-cred",
		"secret_scope":   ScopeExitCredentials,
		"rotation_days":  45,
		"secret_payload": "persist-secret-payload",
		"kms_health_url": kmsSrv.URL + "/healthz",
	})
	if rr := doF68Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF68Req(mux, http.MethodGet, CanonicalRoute+"/sec-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF68Req(mux, http.MethodPost, CanonicalRoute+"/sec-persist/probe", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded probe, got %d", rr.Code)
	}
	var pr probeResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &pr)
	if !pr.DegradedFallbackUsed || pr.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, pr)
	}

	_ = db.Close()
	_, mux2, guard2, db2 := newF68TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF68Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF68Req(mux2, http.MethodGet, CanonicalRoute+"/sec-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded TeamSecretEntry
	_ = json.Unmarshal(rr.Body.Bytes(), &reloaded)
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF68TestEnv(t, filepath.Join(t.TempDir(), "f68_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF68Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF68Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF68Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF68Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
