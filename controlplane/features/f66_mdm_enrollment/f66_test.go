package f66_mdm_enrollment

import (
	"bytes"
	"crypto/ed25519"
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

func newF66TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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
	priv := ed25519.NewKeyFromSeed([]byte("66666666666666666666666666666666"))
	svc, err := NewService(Config{
		DB:                   db,
		Guard:                guard,
		EncryptionKey:        []byte("11223344556677889900aabbccddeeff"),
		SigningPrivKey:       priv,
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

func issueF66Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF66Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF66AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF66TestEnv(t, filepath.Join(t.TempDir(), "f66_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"fleet_name":"corp-mac","mdm_vendor":"jamf","max_devices":500,"enrollment_token":"tok-1"}`)
	if rr := doF66Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF66Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF66Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF66Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF66Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Actor-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Actor-Id, got %d", rr.Code)
	}
}

func TestF66CRUDAESGCMEd25519IdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF66TestEnv(t, filepath.Join(t.TempDir(), "f66_crud.db"), nil)
	defer db.Close()

	tok := issueF66Token(t, guard, "tenant-a", "ops-1", "operator")

	if rr := doF66Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"fleet_name":"bad","mdm_vendor":"unknown","max_devices":10,"enrollment_token":"t"}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid vendor, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"mdm-01","fleet_name":"eng-laptops","mdm_vendor":"kandji","max_devices":1200,"enrollment_token":"kandji-zero-touch-secret"}`)
	rr := doF66Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f66-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created MDMFleetProfile
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	if !svc.VerifyProfileSignature(created) {
		t.Fatalf("expected valid Ed25519 profile signature")
	}
	plain, err := svc.DecryptEnrollmentToken(created)
	if err != nil || plain != "kandji-zero-touch-secret" {
		t.Fatalf("expected decrypted enrollment token match, got %q err=%v", plain, err)
	}

	rr = doF66Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f66-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"mdm-02","fleet_name":"other","mdm_vendor":"intune","max_devices":100,"enrollment_token":"t2"}`)
	if rr := doF66Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f66-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	if rr := doF66Req(mux, http.MethodGet, AliasRoute+"/mdm-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF66Req(mux, http.MethodPatch, CanonicalRoute+"/mdm-01", tok, []byte(`{"version":1,"max_devices":2500}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF66Req(mux, http.MethodPatch, CanonicalRoute+"/mdm-01", tok, []byte(`{"version":1,"max_devices":50}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	if rr := doF66Req(mux, http.MethodDelete, CanonicalRoute+"/mdm-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF66Req(mux, http.MethodGet, CanonicalRoute+"/mdm-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF66Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF66IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	mdmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer mdmSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f66_persist.db")
	_, mux, guard, db := newF66TestEnv(t, dbPath, nil)
	tokA := issueF66Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF66Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"fleet_name":"ssrf","mdm_vendor":"jamf","max_devices":10,"enrollment_token":"t","mdm_webhook_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF66Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":               "mdm-persist",
		"fleet_name":       "persist-fleet",
		"mdm_vendor":       VendorJamf,
		"max_devices":      400,
		"enrollment_token": "persist-tok",
		"mdm_webhook_url":  mdmSrv.URL + "/mdm/push",
	})
	if rr := doF66Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF66Req(mux, http.MethodGet, CanonicalRoute+"/mdm-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF66Req(mux, http.MethodPost, CanonicalRoute+"/mdm-persist/push", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded push, got %d", rr.Code)
	}
	var er enrollResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &er)
	if !er.DegradedFallbackUsed || er.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, er)
	}

	_ = db.Close()
	_, mux2, guard2, db2 := newF66TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF66Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF66Req(mux2, http.MethodGet, CanonicalRoute+"/mdm-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded MDMFleetProfile
	_ = json.Unmarshal(rr.Body.Bytes(), &reloaded)
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF66TestEnv(t, filepath.Join(t.TempDir(), "f66_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF66Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF66Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF66Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF66Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
