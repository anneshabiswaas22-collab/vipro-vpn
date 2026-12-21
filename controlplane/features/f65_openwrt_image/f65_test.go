package f65_openwrt_image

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

const (
	testSHA256A = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testSHA256B = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
)

func newF65TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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

func issueF65Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF65Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF65AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF65TestEnv(t, filepath.Join(t.TempDir(), "f65_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"release_name":"vipro-24.10.0","router_model":"gl-mt3000","openwrt_version":"24.10.0","image_sha256":"` + testSHA256A + `"}`)
	if rr := doF65Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF65Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF65Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF65Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF65Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Tenant-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Tenant-Id, got %d", rr.Code)
	}
}

func TestF65CRUDEd25519IdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF65TestEnv(t, filepath.Join(t.TempDir(), "f65_crud.db"), nil)
	defer db.Close()

	tok := issueF65Token(t, guard, "tenant-a", "ops-1", "operator")

	// Invalid router model rejected -> 400
	badModel := []byte(`{"release_name":"vipro-bad","router_model":"unknown-router","openwrt_version":"24.10.0","image_sha256":"` + testSHA256A + `"}`)
	if rr := doF65Req(mux, http.MethodPost, CanonicalRoute, tok, badModel, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid router_model, got %d", rr.Code)
	}

	// Invalid SHA256 rejected -> 400
	badSHA := []byte(`{"release_name":"vipro-bad-sha","router_model":"gl-mt3000","openwrt_version":"24.10.0","image_sha256":"deadbeef"}`)
	if rr := doF65Req(mux, http.MethodPost, CanonicalRoute, tok, badSHA, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid image_sha256, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"img-01","release_name":"vipro-24.10.0-mt3000","router_model":"gl-mt3000","openwrt_version":"24.10.0","image_sha256":"` + testSHA256A + `"}`)
	rr := doF65Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f65-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created RouterImageRelease
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	if !svc.VerifyManifestSignature(created) {
		t.Fatalf("expected valid Ed25519 manifest signature")
	}
	if created.VerifyState != VerifyStatePending {
		t.Fatalf("expected pending verify_state, got %s", created.VerifyState)
	}

	// Idempotency replay & 409 mismatch
	rr = doF65Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f65-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"img-02","release_name":"vipro-24.10.0-mt6000","router_model":"gl-mt6000","openwrt_version":"24.10.0","image_sha256":"` + testSHA256B + `"}`)
	if rr := doF65Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f65-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	// Alias route GET + optimistic lock PATCH
	if rr := doF65Req(mux, http.MethodGet, AliasRoute+"/img-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF65Req(mux, http.MethodPatch, CanonicalRoute+"/img-01", tok, []byte(`{"version":1,"router_model":"gl-axt1800","openwrt_version":"24.10.1"}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF65Req(mux, http.MethodPatch, CanonicalRoute+"/img-01", tok, []byte(`{"version":1,"image_sha256":"`+testSHA256B+`"}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	// Soft-delete non-resurrection
	if rr := doF65Req(mux, http.MethodDelete, CanonicalRoute+"/img-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF65Req(mux, http.MethodGet, CanonicalRoute+"/img-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF65Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF65IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	mirrorSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer mirrorSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f65_persist.db")
	_, mux, guard, db := newF65TestEnv(t, dbPath, nil)
	tokA := issueF65Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF65Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"release_name":"vipro-ssrf","router_model":"openwrt-generic","openwrt_version":"24.10.0","image_sha256":"` + testSHA256A + `","mirror_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF65Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":              "img-persist",
		"release_name":    "vipro-24.10.0-mt6000",
		"router_model":    ModelGLMT6000,
		"openwrt_version": "24.10.0",
		"image_sha256":    testSHA256B,
		"mirror_url":      mirrorSrv.URL + "/releases/gl-mt6000.bin",
	})
	if rr := doF65Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF65Req(mux, http.MethodGet, CanonicalRoute+"/img-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF65Req(mux, http.MethodPost, CanonicalRoute+"/img-persist/verify", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded verify, got %d", rr.Code)
	}
	var vr verifyImageResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &vr)
	if !vr.DegradedFallbackUsed || vr.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, vr)
	}
	if vr.VerifyState != VerifyStateDegraded {
		t.Fatalf("expected degraded verify_state, got %s", vr.VerifyState)
	}

	_ = db.Close()
	_, mux2, guard2, db2 := newF65TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF65Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF65Req(mux2, http.MethodGet, CanonicalRoute+"/img-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded RouterImageRelease
	_ = json.Unmarshal(rr.Body.Bytes(), &reloaded)
	if !reloaded.DegradedFallbackUsed || reloaded.LastVerifyCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF65TestEnv(t, filepath.Join(t.TempDir(), "f65_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF65Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF65Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF65Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF65Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
