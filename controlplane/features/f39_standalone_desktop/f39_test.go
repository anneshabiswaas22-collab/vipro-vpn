package f39_standalone_desktop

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
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
)

func newTestEnv(t *testing.T, dbPath string, pub ed25519.PublicKey, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
	t.Helper()
	db, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("open bbolt: %v", err)
	}
	secret := []byte("0123456789abcdef0123456789abcdef")
	keychainKey := []byte("fedcba9876543210fedcba9876543210")

	guard, err := auth.NewGuard(db, secret)
	if err != nil {
		_ = db.Close()
		t.Fatalf("new guard: %v", err)
	}
	svc, err := NewService(Config{
		DB:                   db,
		Guard:                guard,
		KeychainKey:          keychainKey,
		UpdatePublicKey:      pub,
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

func issueToken(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{
		TenantID: tenantID,
		ActorID:  actorID,
		Roles:    roles,
	}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doJSONReq(mux *http.ServeMux, method, path, token string, body []byte, extraHeaders map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	return rr
}

func TestF39AuthRBACAndSpoofedHeaderFailClosed(t *testing.T) {
	pub, _, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	dbPath := filepath.Join(t.TempDir(), "f39_auth.db")
	_, mux, guard, db := newTestEnv(t, dbPath, pub, nil)
	defer db.Close()

	payload := []byte(`{"device_id":"win-01","os_bridge_profile":"windows_wintun_wfp","last_seq":1}`)

	// Missing Authorization -> 401
	rr := doJSONReq(mux, http.MethodPost, CanonicalRoute, "", payload, nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d: %s", rr.Code, rr.Body.String())
	}

	// Invalid Bearer token -> 401
	rr = doJSONReq(mux, http.MethodGet, CanonicalRoute, "invalid.token.value", nil, nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with invalid token, got %d", rr.Code)
	}

	// Viewer role attempting POST -> 403
	viewerTok := issueToken(t, guard, "tenant-a", "actor-viewer", "viewer")
	rr = doJSONReq(mux, http.MethodPost, CanonicalRoute, viewerTok, payload, nil)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d: %s", rr.Code, rr.Body.String())
	}

	// Valid Bearer token with spoofed X-Tenant-Id / X-Actor-Id -> 401
	adminTok := issueToken(t, guard, "tenant-a", "actor-admin", "admin")
	rr = doJSONReq(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{
		"X-Tenant-Id": "tenant-evil",
	})
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Tenant-Id, got %d: %s", rr.Code, rr.Body.String())
	}
	rr = doJSONReq(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{
		"X-Actor-Id": "actor-evil",
	})
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Actor-Id, got %d: %s", rr.Code, rr.Body.String())
	}
}

func TestF39CRUDKeychainEd25519IdempotencyOptimisticLockAndSoftDelete(t *testing.T) {
	pub, priv, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	dbPath := filepath.Join(t.TempDir(), "f39_crud.db")
	svc, mux, guard, db := newTestEnv(t, dbPath, pub, nil)
	defer db.Close()

	tok := issueToken(t, guard, "tenant-a", "actor-ops", "operator")

	// Invalid bridge profile -> 400
	rr := doJSONReq(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"device_id":"d1","os_bridge_profile":"invalid_driver"}`), nil)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid os_bridge_profile, got %d: %s", rr.Code, rr.Body.String())
	}

	manifest := UpdateManifest{
		Version:    "2.8.1",
		Platform:   BridgeMacOSNEPF,
		SHA256Hex:  crypto.SHA256Hex([]byte("vipro-vpn-desktop-2.8.1.dmg")),
		Channel:    "stable",
		ReleasedAt: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC),
	}
	manifestBytes, err := canonicalManifestBytes(manifest)
	if err != nil {
		t.Fatalf("canonical manifest: %v", err)
	}
	validSig := crypto.SignEd25519(priv, manifestBytes)

	// POST create with AES-256-GCM keychain secret + valid Ed25519 update signature + Idempotency-Key -> 201
	createBody, _ := json.Marshal(map[string]any{
		"id":                    "desk-01",
		"device_id":             "macbook-pro-01",
		"os_bridge_profile":     BridgeMacOSNEPF,
		"air_gapped_local_mode": false,
		"last_seq":              10,
		"pending_ops":           2,
		"keychain_secret":       "super-secret-wireguard-psk",
		"keychain_key_id":       "os-keychain-v1",
		"update_manifest":       manifest,
		"update_signature":      validSig,
	})
	rr = doJSONReq(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{
		"Idempotency-Key": "idem-f39-001",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201 on create, got %d: %s", rr.Code, rr.Body.String())
	}
	if cc := rr.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", cc)
	}

	var created DesktopSyncState
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created state: %v", err)
	}
	if created.KeychainBlobEnc == "" || created.KeychainBlobEnc == "super-secret-wireguard-psk" {
		t.Fatalf("expected encrypted AES-256-GCM keychain blob, got %q", created.KeychainBlobEnc)
	}
	decrypted, err := svc.DecryptKeychainBlob("tenant-a", "desk-01", created.KeychainBlobEnc)
	if err != nil || string(decrypted) != "super-secret-wireguard-psk" {
		t.Fatalf("failed to decrypt keychain blob: err=%v plain=%q", err, string(decrypted))
	}
	if !created.UpdateVerified || !svc.VerifyUpdateManifest(pub, manifest, created.UpdateSignature) {
		t.Fatalf("expected verified Ed25519 update manifest signature")
	}

	// Idempotency replay with same key & body -> 201 replay
	rr = doJSONReq(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{
		"Idempotency-Key": "idem-f39-001",
	})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 idempotency replay, got %d replay=%q", rr.Code, rr.Header().Get("X-Idempotency-Replay"))
	}

	// Idempotency mismatch with same key & different body -> 409
	diffBody := []byte(`{"id":"desk-02","device_id":"linux-01","os_bridge_profile":"linux_nftables_ebpf","last_seq":1}`)
	rr = doJSONReq(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{
		"Idempotency-Key": "idem-f39-001",
	})
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency payload mismatch, got %d: %s", rr.Code, rr.Body.String())
	}

	// Verify update endpoint rejects tampered signature -> 400
	badVerifyBody, _ := json.Marshal(map[string]any{
		"manifest":  manifest,
		"signature": "tampered-signature",
	})
	rr = doJSONReq(mux, http.MethodPost, AliasRoute+"/desk-01/verify-update", tok, badVerifyBody, nil)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on tampered Ed25519 signature, got %d: %s", rr.Code, rr.Body.String())
	}

	// GET via alias route
	rr = doJSONReq(mux, http.MethodGet, AliasRoute+"/desk-01", tok, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d: %s", rr.Code, rr.Body.String())
	}

	// PATCH with correct version -> 200 (version 2)
	rr = doJSONReq(mux, http.MethodPatch, CanonicalRoute+"/desk-01", tok, []byte(`{"version":1,"last_seq":15,"pending_ops":0}`), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH, got %d: %s", rr.Code, rr.Body.String())
	}
	var updated DesktopSyncState
	if err := json.Unmarshal(rr.Body.Bytes(), &updated); err != nil {
		t.Fatalf("decode updated state: %v", err)
	}
	if updated.Version != 2 || updated.LastSeq != 15 || updated.PendingOps != 0 {
		t.Fatalf("unexpected updated state: %+v", updated)
	}

	// PATCH with stale version -> 409
	rr = doJSONReq(mux, http.MethodPatch, CanonicalRoute+"/desk-01", tok, []byte(`{"version":1,"last_seq":20}`), nil)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale version PATCH, got %d: %s", rr.Code, rr.Body.String())
	}

	// DELETE cascading soft-delete -> 200
	rr = doJSONReq(mux, http.MethodDelete, CanonicalRoute+"/desk-01", tok, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d: %s", rr.Code, rr.Body.String())
	}

	// Non-resurrection checks
	rr = doJSONReq(mux, http.MethodGet, CanonicalRoute+"/desk-01", tok, nil, nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on GET after soft-delete, got %d", rr.Code)
	}
	rr = doJSONReq(mux, http.MethodPatch, CanonicalRoute+"/desk-01", tok, []byte(`{"version":3,"last_seq":99}`), nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on PATCH after soft-delete, got %d", rr.Code)
	}
	rr = doJSONReq(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on POST resurrection of tombstoned state, got %d: %s", rr.Code, rr.Body.String())
	}
}

func TestF39CrossTenantIDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	// Failing relay/updater server to exercise COL22_PROVIDER_UNAVAILABLE degraded fallback
	relaySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer relaySrv.Close()

	pub, _, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	dbPath := filepath.Join(t.TempDir(), "f39_persist.db")
	_, mux, guard, db := newTestEnv(t, dbPath, pub, nil)

	tokA := issueToken(t, guard, "tenant-a", "actor-a", "admin")
	tokB := issueToken(t, guard, "tenant-b", "actor-b", "admin")

	// SSRF metadata endpoint rejection -> 400
	ssrfBody := []byte(`{"device_id":"linux-ssrf","os_bridge_profile":"linux_nftables_ebpf","probe_url":"https://169.254.169.254/latest/meta-data"}`)
	rr := doJSONReq(mux, http.MethodPost, CanonicalRoute, tokA, ssrfBody, nil)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for SSRF probe URL, got %d: %s", rr.Code, rr.Body.String())
	}

	// Create state for tenant A with test loopback relay URL
	createBody, _ := json.Marshal(map[string]any{
		"id":                "desk-persist",
		"device_id":         "linux-workstation-01",
		"os_bridge_profile": BridgeLinuxNftablesEBPF,
		"probe_url":         relaySrv.URL + "/update-check",
	})
	rr = doJSONReq(mux, http.MethodPost, CanonicalRoute, tokA, createBody, nil)
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201 on create, got %d: %s", rr.Code, rr.Body.String())
	}

	// Cross-tenant IDOR: tenant B cannot GET, PATCH, or DELETE tenant A's state
	for _, tc := range []struct {
		method string
		body   []byte
	}{
		{http.MethodGet, nil},
		{http.MethodPatch, []byte(`{"version":1,"last_seq":5}`)},
		{http.MethodDelete, nil},
	} {
		rr = doJSONReq(mux, tc.method, CanonicalRoute+"/desk-persist", tokB, tc.body, nil)
		if rr.Code != http.StatusNotFound {
			t.Fatalf("expected 404 cross-tenant %s, got %d", tc.method, rr.Code)
		}
	}

	// Probe triggers deterministic degraded fallback COL22_PROVIDER_UNAVAILABLE
	rr = doJSONReq(mux, http.MethodPost, CanonicalRoute+"/desk-persist/probe", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded probe, got %d: %s", rr.Code, rr.Body.String())
	}
	var pr probeResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &pr); err != nil {
		t.Fatalf("decode probe response: %v", err)
	}
	if !pr.DegradedFallbackUsed || pr.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, pr)
	}

	// Close & reopen bbolt DB to verify persistence across restarts
	if err := db.Close(); err != nil {
		t.Fatalf("close db: %v", err)
	}
	_, mux2, guard2, db2 := newTestEnv(t, dbPath, pub, nil)
	defer db2.Close()

	tokA2 := issueToken(t, guard2, "tenant-a", "actor-a", "viewer")
	rr = doJSONReq(mux2, http.MethodGet, CanonicalRoute+"/desk-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d: %s", rr.Code, rr.Body.String())
	}
	var reloaded DesktopSyncState
	if err := json.Unmarshal(rr.Body.Bytes(), &reloaded); err != nil {
		t.Fatalf("decode reloaded state: %v", err)
	}
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded fallback flag, got %+v", reloaded)
	}

	// Rate limiting -> 429 + Retry-After
	rlDBPath := filepath.Join(t.TempDir(), "f39_rl.db")
	_, rlMux, rlGuard, rlDB := newTestEnv(t, rlDBPath, pub, ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueToken(t, rlGuard, "tenant-rl", "actor-rl", "viewer")
	for i := 0; i < 2; i++ {
		if rr := doJSONReq(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil); rr.Code != http.StatusOK {
			t.Fatalf("expected 200 for request %d, got %d", i+1, rr.Code)
		}
	}
	rr = doJSONReq(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 when rate limit exhausted, got %d", rr.Code)
	}
	if rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429")
	}
}
