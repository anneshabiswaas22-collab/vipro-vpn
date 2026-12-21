package f77_airgap_appliance

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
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

func newF77TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		_ = db.Close()
		t.Fatalf("gen ed25519: %v", err)
	}
	svc, err := NewService(Config{
		DB:                   db,
		Guard:                guard,
		AESKey:               []byte("abcdef0123456789abcdef0123456789"),
		SigningPrivateKey:    priv,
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

func issueF77Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF77Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF77AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF77TestEnv(t, filepath.Join(t.TempDir(), "f77_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"appliance_name":"scif-01","isolation_tier":"scif_offline","offline_bundle_ttl_hours":168,"seal_key":"hsm-seal-001"}`)
	if rr := doF77Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF77Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF77Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF77Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF77Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Tenant-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Tenant-Id, got %d", rr.Code)
	}
}

func TestF77CRUDAESGCMEd25519IdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF77TestEnv(t, filepath.Join(t.TempDir(), "f77_crud.db"), nil)
	defer db.Close()

	tok := issueF77Token(t, guard, "tenant-a", "ops-1", "operator")

	if rr := doF77Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"appliance_name":"bad","isolation_tier":"public_cloud","offline_bundle_ttl_hours":24,"seal_key":"k"}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid tier, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"agp-01","appliance_name":"enclave-eu","isolation_tier":"sovereign_enclave","offline_bundle_ttl_hours":72,"seal_key":"seal-secret-77"}`)
	rr := doF77Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f77-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created AirgapAppliance
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	if !svc.VerifyApplianceSignature(created) {
		t.Fatalf("expected valid Ed25519 appliance signature")
	}
	if pt, err := svc.DecryptSealKey(created); err != nil || pt != "seal-secret-77" {
		t.Fatalf("expected decrypted seal key, got %q err=%v", pt, err)
	}

	rr = doF77Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f77-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"agp-02","appliance_name":"other","isolation_tier":"factory_dmz","offline_bundle_ttl_hours":48,"seal_key":"other"}`)
	if rr := doF77Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f77-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	if rr := doF77Req(mux, http.MethodGet, AliasRoute+"/agp-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF77Req(mux, http.MethodPatch, CanonicalRoute+"/agp-01", tok, []byte(`{"version":1,"offline_bundle_ttl_hours":336}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF77Req(mux, http.MethodPatch, CanonicalRoute+"/agp-01", tok, []byte(`{"version":1,"offline_bundle_ttl_hours":24}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	if rr := doF77Req(mux, http.MethodDelete, CanonicalRoute+"/agp-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF77Req(mux, http.MethodGet, CanonicalRoute+"/agp-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF77Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF77IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer probeSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f77_persist.db")
	_, mux, guard, db := newF77TestEnv(t, dbPath, nil)
	tokA := issueF77Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF77Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"appliance_name":"ssrf","isolation_tier":"scif_offline","offline_bundle_ttl_hours":24,"seal_key":"x","sync_probe_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF77Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":                       "agp-persist",
		"appliance_name":           "persist-appliance",
		"isolation_tier":           "classified_airgap",
		"offline_bundle_ttl_hours": 168,
		"seal_key":                 "seal-persist",
		"sync_probe_url":           probeSrv.URL + "/sync",
	})
	if rr := doF77Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF77Req(mux, http.MethodGet, CanonicalRoute+"/agp-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF77Req(mux, http.MethodPost, CanonicalRoute+"/agp-persist/probe", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded probe, got %d", rr.Code)
	}
	var pr probeResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &pr)
	if !pr.DegradedFallbackUsed || pr.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, pr)
	}

	_ = db.Close()
	_, mux2, guard2, db2 := newF77TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF77Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF77Req(mux2, http.MethodGet, CanonicalRoute+"/agp-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded AirgapAppliance
	_ = json.Unmarshal(rr.Body.Bytes(), &reloaded)
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF77TestEnv(t, filepath.Join(t.TempDir(), "f77_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF77Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF77Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF77Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF77Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
