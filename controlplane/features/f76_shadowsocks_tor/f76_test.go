package f76_shadowsocks_tor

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

func newF76TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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

func issueF76Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF76Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF76AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF76TestEnv(t, filepath.Join(t.TempDir(), "f76_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"bridge_name":"obfs4-eu","transport_mode":"tor_obfs4","bridge_port":443,"bridge_credential":"cert=abc123"}`)
	if rr := doF76Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF76Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF76Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF76Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF76Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Actor-Roles": "admin"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Actor-Roles, got %d", rr.Code)
	}
}

func TestF76CRUDAESGCMHMACIdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF76TestEnv(t, filepath.Join(t.TempDir(), "f76_crud.db"), nil)
	defer db.Close()

	tok := issueF76Token(t, guard, "tenant-a", "ops-1", "operator")

	if rr := doF76Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"bridge_name":"bad","transport_mode":"plain_http","bridge_port":80,"bridge_credential":"x"}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid transport mode, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"brg-01","bridge_name":"ss2022-edge","transport_mode":"shadowsocks_2022","bridge_port":8443,"bridge_credential":"ss-psk-secret"}`)
	rr := doF76Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f76-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created FallbackBridgeProfile
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	if !svc.VerifyBridgeSignature(created) {
		t.Fatalf("expected valid HMAC-SHA256 bridge signature")
	}
	if pt, err := svc.DecryptBridgeCredential(created); err != nil || pt != "ss-psk-secret" {
		t.Fatalf("expected decrypted bridge credential, got %q err=%v", pt, err)
	}

	rr = doF76Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f76-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"brg-02","bridge_name":"other","transport_mode":"tor_snowflake","bridge_port":443,"bridge_credential":"other"}`)
	if rr := doF76Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f76-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	if rr := doF76Req(mux, http.MethodGet, AliasRoute+"/brg-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF76Req(mux, http.MethodPatch, CanonicalRoute+"/brg-01", tok, []byte(`{"version":1,"bridge_port":443}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF76Req(mux, http.MethodPatch, CanonicalRoute+"/brg-01", tok, []byte(`{"version":1,"bridge_port":8080}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	if rr := doF76Req(mux, http.MethodDelete, CanonicalRoute+"/brg-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF76Req(mux, http.MethodGet, CanonicalRoute+"/brg-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF76Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF76IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer probeSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f76_persist.db")
	_, mux, guard, db := newF76TestEnv(t, dbPath, nil)
	tokA := issueF76Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF76Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"bridge_name":"ssrf","transport_mode":"tor_obfs4","bridge_port":443,"bridge_credential":"x","bridge_probe_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF76Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":                "brg-persist",
		"bridge_name":       "persist-bridge",
		"transport_mode":    "hybrid_auto",
		"bridge_port":       443,
		"bridge_credential": "cred-persist",
		"bridge_probe_url":  probeSrv.URL + "/bridge-health",
	})
	if rr := doF76Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF76Req(mux, http.MethodGet, CanonicalRoute+"/brg-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF76Req(mux, http.MethodPost, CanonicalRoute+"/brg-persist/probe", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded probe, got %d", rr.Code)
	}
	var pr probeResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &pr)
	if !pr.DegradedFallbackUsed || pr.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, pr)
	}

	_ = db.Close()
	_, mux2, guard2, db2 := newF76TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF76Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF76Req(mux2, http.MethodGet, CanonicalRoute+"/brg-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded FallbackBridgeProfile
	_ = json.Unmarshal(rr.Body.Bytes(), &reloaded)
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF76TestEnv(t, filepath.Join(t.TempDir(), "f76_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF76Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF76Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF76Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF76Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
