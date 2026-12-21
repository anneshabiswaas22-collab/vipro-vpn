package f53_kill_switch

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

func newF53TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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

func issueF53Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF53Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF53AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF53TestEnv(t, filepath.Join(t.TempDir(), "f53_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"device_id":"dev-linux-01","firewall_backend":"nftables","block_ipv6_leaks":true,"block_dns_leaks":true,"lan_bypass_enabled":false}`)
	if rr := doF53Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF53Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF53Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF53Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF53Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Tenant-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Tenant-Id, got %d", rr.Code)
	}
}

func TestF53CRUDEd25519IdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF53TestEnv(t, filepath.Join(t.TempDir(), "f53_crud.db"), nil)
	defer db.Close()

	tok := issueF53Token(t, guard, "tenant-a", "ops-1", "operator")

	// Invalid firewall backend rejected -> 400
	if rr := doF53Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"device_id":"dev-1","firewall_backend":"iptables","block_ipv6_leaks":true,"block_dns_leaks":true}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid firewall_backend, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"ks-01","device_id":"dev-mac-01","firewall_backend":"pf","block_ipv6_leaks":true,"block_dns_leaks":true,"lan_bypass_enabled":false}`)
	rr := doF53Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f53-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created KillSwitchPolicy
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	if !svc.VerifyAttestationSignature(created) {
		t.Fatalf("expected valid Ed25519 attestation signature")
	}
	if created.AuditState != AuditStateSealed {
		t.Fatalf("expected sealed audit state, got %s", created.AuditState)
	}

	// Idempotency replay & 409 mismatch
	rr = doF53Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f53-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"ks-02","device_id":"dev-win-02","firewall_backend":"wfp","block_ipv6_leaks":true,"block_dns_leaks":true}`)
	if rr := doF53Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f53-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	// Alias route GET + optimistic lock PATCH
	if rr := doF53Req(mux, http.MethodGet, AliasRoute+"/ks-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF53Req(mux, http.MethodPatch, CanonicalRoute+"/ks-01", tok, []byte(`{"version":1,"firewall_backend":"nftables","lan_bypass_enabled":true}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF53Req(mux, http.MethodPatch, CanonicalRoute+"/ks-01", tok, []byte(`{"version":1,"block_dns_leaks":false}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	// Soft-delete non-resurrection
	if rr := doF53Req(mux, http.MethodDelete, CanonicalRoute+"/ks-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF53Req(mux, http.MethodGet, CanonicalRoute+"/ks-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF53Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF53IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer probeSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f53_persist.db")
	_, mux, guard, db := newF53TestEnv(t, dbPath, nil)
	tokA := issueF53Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF53Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"device_id":"dev-ssrf","firewall_backend":"nftables","block_ipv6_leaks":true,"block_dns_leaks":true,"leak_probe_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF53Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":                 "ks-persist",
		"device_id":          "dev-win-persist",
		"firewall_backend":   "wfp",
		"block_ipv6_leaks":   true,
		"block_dns_leaks":    true,
		"lan_bypass_enabled": false,
		"leak_probe_url":     probeSrv.URL + "/leak-check",
	})
	if rr := doF53Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF53Req(mux, http.MethodGet, CanonicalRoute+"/ks-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF53Req(mux, http.MethodPost, CanonicalRoute+"/ks-persist/audit", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded audit, got %d", rr.Code)
	}
	var ar leakAuditResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &ar)
	if !ar.DegradedFallbackUsed || ar.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, ar)
	}
	if ar.AuditState != AuditStateDegraded {
		t.Fatalf("expected degraded audit_state, got %s", ar.AuditState)
	}

	_ = db.Close()
	_, mux2, guard2, db2 := newF53TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF53Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF53Req(mux2, http.MethodGet, CanonicalRoute+"/ks-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded KillSwitchPolicy
	_ = json.Unmarshal(rr.Body.Bytes(), &reloaded)
	if !reloaded.DegradedFallbackUsed || reloaded.LastAuditCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF53TestEnv(t, filepath.Join(t.TempDir(), "f53_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF53Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF53Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF53Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF53Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
