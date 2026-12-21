package f62_zk_billing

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

func newF62TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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
	priv := ed25519.NewKeyFromSeed([]byte("62626262626262626262626262626262"))
	svc, err := NewService(Config{
		DB:                   db,
		Guard:                guard,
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

func issueF62Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF62Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF62AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF62TestEnv(t, filepath.Join(t.TempDir(), "f62_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"voucher_label":"anon-q1","plan_tier":"privacy_pro","credit_days":90,"blinded_token_seed":"seed-1"}`)
	if rr := doF62Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF62Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF62Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF62Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF62Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Tenant-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Tenant-Id, got %d", rr.Code)
	}
}

func TestF62CRUDEd25519IdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF62TestEnv(t, filepath.Join(t.TempDir(), "f62_crud.db"), nil)
	defer db.Close()

	tok := issueF62Token(t, guard, "tenant-a", "ops-1", "operator")

	if rr := doF62Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"voucher_label":"bad","plan_tier":"free","credit_days":30,"blinded_token_seed":"s"}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid tier, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"zkv-01","voucher_label":"annual-anon","plan_tier":"enterprise_zk","credit_days":365,"blinded_token_seed":"blind-seed-999"}`)
	rr := doF62Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f62-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created ZKBillingVoucher
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	if len(created.BlindedCommitmentSHA256) != 64 || !svc.VerifyVoucherReceipt(created) {
		t.Fatalf("expected valid blinded commitment & Ed25519 receipt")
	}

	rr = doF62Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f62-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"zkv-02","voucher_label":"other","plan_tier":"mesh_team","credit_days":30,"blinded_token_seed":"s2"}`)
	if rr := doF62Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f62-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	if rr := doF62Req(mux, http.MethodGet, AliasRoute+"/zkv-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF62Req(mux, http.MethodPatch, CanonicalRoute+"/zkv-01", tok, []byte(`{"version":1,"credit_days":730}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF62Req(mux, http.MethodPatch, CanonicalRoute+"/zkv-01", tok, []byte(`{"version":1,"credit_days":10}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	if rr := doF62Req(mux, http.MethodDelete, CanonicalRoute+"/zkv-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF62Req(mux, http.MethodGet, CanonicalRoute+"/zkv-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF62Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF62IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	verifierSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer verifierSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f62_persist.db")
	_, mux, guard, db := newF62TestEnv(t, dbPath, nil)
	tokA := issueF62Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF62Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"voucher_label":"ssrf","plan_tier":"privacy_pro","credit_days":30,"blinded_token_seed":"s","verification_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF62Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":                 "zkv-persist",
		"voucher_label":      "persist-voucher",
		"plan_tier":          TierPrivacyPro,
		"credit_days":        180,
		"blinded_token_seed": "persist-seed",
		"verification_url":   verifierSrv.URL + "/verify",
	})
	if rr := doF62Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF62Req(mux, http.MethodGet, CanonicalRoute+"/zkv-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF62Req(mux, http.MethodPost, CanonicalRoute+"/zkv-persist/verify", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded verify, got %d", rr.Code)
	}
	var vr verifyResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &vr)
	if !vr.DegradedFallbackUsed || vr.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, vr)
	}

	_ = db.Close()
	_, mux2, guard2, db2 := newF62TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF62Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF62Req(mux2, http.MethodGet, CanonicalRoute+"/zkv-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded ZKBillingVoucher
	_ = json.Unmarshal(rr.Body.Bytes(), &reloaded)
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF62TestEnv(t, filepath.Join(t.TempDir(), "f62_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF62Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF62Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF62Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF62Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
