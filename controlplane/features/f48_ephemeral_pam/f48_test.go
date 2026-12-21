package f48_ephemeral_pam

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

func newF48TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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

func issueF48Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF48Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF48AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF48TestEnv(t, filepath.Join(t.TempDir(), "f48_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"target_kind":"ssh","target_host":"bastion-01.prod.internal","principal_email":"alice@example.com","ttl_seconds":900}`)
	if rr := doF48Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF48Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF48Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF48Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF48Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Tenant-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Tenant-Id, got %d", rr.Code)
	}
}

func TestF48CRUDEd25519IdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF48TestEnv(t, filepath.Join(t.TempDir(), "f48_crud.db"), nil)
	defer db.Close()

	tok := issueF48Token(t, guard, "tenant-a", "ops-1", "operator")

	// Invalid TTL rejected -> 400
	if rr := doF48Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"target_kind":"ssh","target_host":"bastion-1","principal_email":"a@b.com","ttl_seconds":10}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for TTL < 60, got %d", rr.Code)
	}
	// Invalid target_kind rejected -> 400
	if rr := doF48Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"target_kind":"rdp","target_host":"bastion-1","principal_email":"a@b.com","ttl_seconds":300}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid target_kind, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"pam-01","target_kind":"k8s","target_host":"k8s-eu-01.example.com","principal_email":"sre@example.com","ttl_seconds":600,"asciicast_digest":"sha256:abc123"}`)
	rr := doF48Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f48-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created EphemeralPAMSession
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	if !svc.VerifyCertReceipt(created) {
		t.Fatalf("expected valid Ed25519 cert receipt signature")
	}

	// Idempotency replay & 409 mismatch
	rr = doF48Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f48-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"pam-02","target_kind":"ssh","target_host":"other","principal_email":"sre@example.com","ttl_seconds":300}`)
	if rr := doF48Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f48-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	// Alias route GET + optimistic lock PATCH
	if rr := doF48Req(mux, http.MethodGet, AliasRoute+"/pam-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF48Req(mux, http.MethodPatch, CanonicalRoute+"/pam-01", tok, []byte(`{"version":1,"risk_state":"flagged","ttl_seconds":300}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF48Req(mux, http.MethodPatch, CanonicalRoute+"/pam-01", tok, []byte(`{"version":1,"risk_state":"clean"}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	// Soft-delete non-resurrection
	if rr := doF48Req(mux, http.MethodDelete, CanonicalRoute+"/pam-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF48Req(mux, http.MethodGet, CanonicalRoute+"/pam-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF48Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF48IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	detectorSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer detectorSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f48_persist.db")
	_, mux, guard, db := newF48TestEnv(t, dbPath, nil)
	tokA := issueF48Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF48Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"target_kind":"ssh","target_host":"bastion-1","principal_email":"a@b.com","ttl_seconds":300,"audit_probe_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF48Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":              "pam-persist",
		"target_kind":     "ssh",
		"target_host":     "bastion-persist.example.com",
		"principal_email": "alice@example.com",
		"ttl_seconds":     1200,
		"audit_probe_url": detectorSrv.URL + "/detect",
	})
	if rr := doF48Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF48Req(mux, http.MethodGet, CanonicalRoute+"/pam-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF48Req(mux, http.MethodPost, CanonicalRoute+"/pam-persist/audit", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded audit probe, got %d", rr.Code)
	}
	var ar auditProbeResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &ar)
	if !ar.DegradedFallbackUsed || ar.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, ar)
	}

	_ = db.Close()
	_, mux2, guard2, db2 := newF48TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF48Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF48Req(mux2, http.MethodGet, CanonicalRoute+"/pam-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded EphemeralPAMSession
	_ = json.Unmarshal(rr.Body.Bytes(), &reloaded)
	if !reloaded.DegradedFallbackUsed || reloaded.LastAuditCode != ErrCodeProviderUnavailable || reloaded.RiskState != RiskStateFlagged {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF48TestEnv(t, filepath.Join(t.TempDir(), "f48_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF48Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF48Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF48Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF48Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
