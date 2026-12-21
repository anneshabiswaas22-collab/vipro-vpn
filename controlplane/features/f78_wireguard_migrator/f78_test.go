package f78_wireguard_migrator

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

func newF78TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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
		AESKey:               []byte("abcdef0123456789abcdef0123456789"),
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

func issueF78Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF78Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF78AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF78TestEnv(t, filepath.Join(t.TempDir(), "f78_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"job_name":"ts-import-1","source_platform":"tailscale","peer_count":42,"import_bundle":"[Interface]\nPrivateKey=abc"}`)
	if rr := doF78Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF78Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF78Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF78Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF78Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Tenant-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Tenant-Id, got %d", rr.Code)
	}
}

func TestF78CRUDAESGCMHMACIdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF78TestEnv(t, filepath.Join(t.TempDir(), "f78_crud.db"), nil)
	defer db.Close()

	tok := issueF78Token(t, guard, "tenant-a", "ops-1", "operator")

	if rr := doF78Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"job_name":"bad-plat","source_platform":"openvpn","peer_count":10,"import_bundle":"x"}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid source_platform, got %d", rr.Code)
	}
	if rr := doF78Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"job_name":"bad-peers","source_platform":"tailscale","peer_count":0,"import_bundle":"x"}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for out-of-range peer_count, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"mig-01","job_name":"prod-tailscale","source_platform":"tailscale","peer_count":250,"dry_run":true,"import_bundle":"wg-config-secret-bundle-99"}`)
	rr := doF78Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f78-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created MigrationJob
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	if !svc.VerifyMigrationSignature(created) {
		t.Fatalf("expected valid HMAC-SHA256 migration signature")
	}
	if pt, err := svc.DecryptImportBundle(created); err != nil || pt != "wg-config-secret-bundle-99" {
		t.Fatalf("expected decrypted import bundle, got %q err=%v", pt, err)
	}

	rr = doF78Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f78-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"mig-02","job_name":"other","source_platform":"headscale","peer_count":10,"import_bundle":"other"}`)
	if rr := doF78Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f78-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	if rr := doF78Req(mux, http.MethodGet, AliasRoute+"/mig-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF78Req(mux, http.MethodPatch, CanonicalRoute+"/mig-01", tok, []byte(`{"version":1,"source_platform":"wireguard_conf","peer_count":300,"dry_run":false}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF78Req(mux, http.MethodPatch, CanonicalRoute+"/mig-01", tok, []byte(`{"version":1,"peer_count":500}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	if rr := doF78Req(mux, http.MethodDelete, CanonicalRoute+"/mig-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF78Req(mux, http.MethodGet, CanonicalRoute+"/mig-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF78Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF78IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer probeSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f78_persist.db")
	_, mux, guard, db := newF78TestEnv(t, dbPath, nil)
	tokA := issueF78Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF78Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"job_name":"ssrf","source_platform":"zerotier","peer_count":5,"import_bundle":"x","import_source_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF78Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":                "mig-persist",
		"job_name":          "persist-migration",
		"source_platform":   "headscale",
		"peer_count":        120,
		"import_bundle":     "bundle-persist",
		"import_source_url": probeSrv.URL + "/export",
	})
	if rr := doF78Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF78Req(mux, http.MethodGet, CanonicalRoute+"/mig-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF78Req(mux, http.MethodPost, CanonicalRoute+"/mig-persist/probe", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded probe, got %d", rr.Code)
	}
	var pr probeResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &pr)
	if !pr.DegradedFallbackUsed || pr.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, pr)
	}

	_ = db.Close()
	_, mux2, guard2, db2 := newF78TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF78Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF78Req(mux2, http.MethodGet, CanonicalRoute+"/mig-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded MigrationJob
	_ = json.Unmarshal(rr.Body.Bytes(), &reloaded)
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF78TestEnv(t, filepath.Join(t.TempDir(), "f78_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF78Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF78Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF78Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF78Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
