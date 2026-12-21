package f54_fido2_mfa

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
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

func newF54TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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

func issueF54Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF54Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF54AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF54TestEnv(t, filepath.Join(t.TempDir(), "f54_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"rp_id":"vpn.vipro.internal","credential_id":"yubikey-cred-001","authenticator_type":"yubikey","reauth_cadence_mins":60,"user_verification_required":true}`)
	if rr := doF54Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF54Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF54Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF54Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF54Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Tenant-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Tenant-Id, got %d", rr.Code)
	}
}

func TestF54CRUDEd25519IdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF54TestEnv(t, filepath.Join(t.TempDir(), "f54_crud.db"), nil)
	defer db.Close()

	tok := issueF54Token(t, guard, "tenant-a", "ops-1", "operator")

	// Invalid cadence (< 5) and invalid authenticator_type rejected -> 400
	if rr := doF54Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"rp_id":"vpn.vipro.internal","credential_id":"c1","authenticator_type":"yubikey","reauth_cadence_mins":2,"user_verification_required":true}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for cadence < 5, got %d", rr.Code)
	}
	if rr := doF54Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"rp_id":"vpn.vipro.internal","credential_id":"c1","authenticator_type":"sms_otp","reauth_cadence_mins":60,"user_verification_required":true}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid authenticator_type, got %d", rr.Code)
	}

	rawCredID := "yubikey-prod-cred-42"
	expectedSum := sha256.Sum256([]byte(rawCredID))
	expectedHash := hex.EncodeToString(expectedSum[:])

	createBody := []byte(`{"id":"fido2-01","rp_id":"vpn.vipro.internal","credential_id":"` + rawCredID + `","authenticator_type":"yubikey","reauth_cadence_mins":120,"user_verification_required":true}`)
	rr := doF54Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f54-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created FIDO2TunnelPolicy
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created: %v", err)
	}
	if created.CredentialHash != expectedHash {
		t.Fatalf("expected credential_hash %s, got %s", expectedHash, created.CredentialHash)
	}
	if !svc.VerifyReceiptSignature(created) {
		t.Fatalf("expected valid Ed25519 MFA assertion receipt signature")
	}

	// Idempotency replay & 409 payload mismatch
	rr = doF54Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f54-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"fido2-02","rp_id":"vpn2.vipro.internal","credential_id":"other-cred","authenticator_type":"passkey","reauth_cadence_mins":60,"user_verification_required":true}`)
	if rr := doF54Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f54-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	// Alias route GET + optimistic lock PATCH
	if rr := doF54Req(mux, http.MethodGet, AliasRoute+"/fido2-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF54Req(mux, http.MethodPatch, CanonicalRoute+"/fido2-01", tok, []byte(`{"version":1,"authenticator_type":"passkey","reauth_cadence_mins":240}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF54Req(mux, http.MethodPatch, CanonicalRoute+"/fido2-01", tok, []byte(`{"version":1,"reauth_cadence_mins":30}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	// Soft-delete non-resurrection
	if rr := doF54Req(mux, http.MethodDelete, CanonicalRoute+"/fido2-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF54Req(mux, http.MethodGet, CanonicalRoute+"/fido2-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF54Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF54IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	idpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer idpSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f54_persist.db")
	_, mux, guard, db := newF54TestEnv(t, dbPath, nil)
	tokA := issueF54Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF54Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"rp_id":"vpn.vipro.internal","credential_id":"ssrf-cred","authenticator_type":"platform_tpm","reauth_cadence_mins":60,"user_verification_required":true,"idp_step_up_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF54Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":                         "fido2-persist",
		"rp_id":                      "vpn.vipro.internal",
		"credential_id":              "tpm-cred-99",
		"authenticator_type":         "platform_tpm",
		"reauth_cadence_mins":        180,
		"user_verification_required": true,
		"idp_step_up_url":            idpSrv.URL + "/step-up",
	})
	if rr := doF54Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF54Req(mux, http.MethodGet, CanonicalRoute+"/fido2-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF54Req(mux, http.MethodPost, CanonicalRoute+"/fido2-persist/verify", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded verify probe, got %d", rr.Code)
	}
	var vr verifyStepUpResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &vr); err != nil {
		t.Fatalf("unmarshal verify response: %v", err)
	}
	if !vr.DegradedFallbackUsed || vr.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, vr)
	}

	_ = db.Close()
	_, mux2, guard2, db2 := newF54TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF54Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF54Req(mux2, http.MethodGet, CanonicalRoute+"/fido2-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded FIDO2TunnelPolicy
	if err := json.Unmarshal(rr.Body.Bytes(), &reloaded); err != nil {
		t.Fatalf("unmarshal reloaded: %v", err)
	}
	if !reloaded.DegradedFallbackUsed || reloaded.LastVerifyCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF54TestEnv(t, filepath.Join(t.TempDir(), "f54_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF54Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF54Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF54Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF54Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
