package f31_sovereign_deploy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"go.etcd.io/bbolt"
)

const testSecret = "f31-test-signing-secret-material-32bytes!"

func newTestEnv(t *testing.T, cfg Config) (*bbolt.DB, *auth.Guard, *Service, *http.ServeMux) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "f31_test.db")
	db, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("open bbolt: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	return newTestEnvFromDB(t, db, cfg)
}

func newTestEnvFromDB(t *testing.T, db *bbolt.DB, cfg Config) (*bbolt.DB, *auth.Guard, *Service, *http.ServeMux) {
	t.Helper()
	guard, err := auth.NewGuard(db, []byte(testSecret))
	if err != nil {
		t.Fatalf("new auth guard: %v", err)
	}
	idemStore, err := idempotency.NewStore(db)
	if err != nil {
		t.Fatalf("new idempotency store: %v", err)
	}
	svc, err := NewService(db, guard, idemStore, cfg)
	if err != nil {
		t.Fatalf("new f31 service: %v", err)
	}
	mux := http.NewServeMux()
	svc.RegisterRoutes(mux)
	return db, guard, svc, mux
}

func issueToken(t *testing.T, g *auth.Guard, tenant, actor string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{
		TenantID: tenant,
		ActorID:  actor,
		Roles:    roles,
	}, time.Hour)
	if err != nil {
		t.Fatalf("issue session token: %v", err)
	}
	return tok
}

func validCreatePayload(releaseVersion string) []byte {
	b, _ := json.Marshal(map[string]any{
		"release_version": releaseVersion,
		"bundle_name":     "vipro-sovereign-" + releaseVersion,
		"helm_chart":      "vipro-vpn-airgap",
		"helm_version":    "1.4.0",
		"airgap_mode":     "strict",
		"airgap_strict":   true,
		"images": []map[string]any{
			{
				"name":       "vipro-controlplane",
				"registry":   "registry.sovereign.internal",
				"repository": "vipro/controlplane",
				"tag":        "1.4.0",
				"digest":     "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			},
			{
				"name":       "vipro-dataplane",
				"registry":   "registry.sovereign.internal",
				"repository": "vipro/dataplane",
				"tag":        "1.4.0",
				"digest":     "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			},
		},
	})
	return b
}

func doReq(mux *http.ServeMux, method, target, token string, body []byte, extraHeaders map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, bytes.NewReader(body))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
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

func TestAuthAndSpoofedHeaderRejection(t *testing.T) {
	_, guard, _, mux := newTestEnv(t, Config{})

	// Missing token -> 401
	rr := doReq(mux, http.MethodGet, CanonicalRoute, "", nil, nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	if got := rr.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", got)
	}

	// Spoofed identity headers without valid token -> 401
	rr = doReq(mux, http.MethodGet, CanonicalRoute, "", nil, map[string]string{
		"X-Tenant-Id": "tenant-evil",
		"X-Actor-Id":  "evil-admin",
	})
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with spoofed headers only, got %d", rr.Code)
	}

	// Viewer cannot POST -> 403
	viewerTok := issueToken(t, guard, "tenant-a", "viewer-1", "viewer")
	rr = doReq(mux, http.MethodPost, CanonicalRoute, viewerTok, validCreatePayload("v1.0.0"), nil)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}

	// Valid tenant-a token with spoofed X-Tenant-Id header must be rejected fail-closed with 401
	adminATok := issueToken(t, guard, "tenant-a", "admin-a", "admin")
	rrSpoof := doReq(mux, http.MethodPost, AliasRoute, adminATok, validCreatePayload("v1.0.1"), map[string]string{
		"X-Tenant-Id": "tenant-b",
	})
	if rrSpoof.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed header with valid token, got %d: %s", rrSpoof.Code, rrSpoof.Body.String())
	}
	rr = doReq(mux, http.MethodPost, AliasRoute, adminATok, validCreatePayload("v1.0.1"), nil)
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201 for admin-a on alias route, got %d: %s", rr.Code, rr.Body.String())
	}
	var resp struct {
		Bundle BundleRecord `json:"bundle"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if resp.Bundle.TenantID != "tenant-a" {
		t.Fatalf("expected tenant_id tenant-a despite spoofed header, got %q", resp.Bundle.TenantID)
	}
}

func TestFullCRUD_Ed25519_AirgapPolicy_Idempotency_OptimisticLock_SoftDelete(t *testing.T) {
	_, guard, svc, mux := newTestEnv(t, Config{})
	tok := issueToken(t, guard, "tenant-alpha", "ops-1", "operator")

	// Air-gap strict rejects :latest tag -> 400
	latestPayload, _ := json.Marshal(map[string]any{
		"release_version": "v2.0.0-bad-latest",
		"helm_chart":      "vipro-vpn-airgap",
		"helm_version":    "2.0.0",
		"airgap_strict":   true,
		"images": []map[string]any{
			{
				"name":       "api",
				"registry":   "registry.sovereign.internal",
				"repository": "vipro/api",
				"tag":        "latest",
				"digest":     "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
			},
		},
	})
	if rr := doReq(mux, http.MethodPost, CanonicalRoute, tok, latestPayload, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for :latest tag in airgap_strict mode, got %d: %s", rr.Code, rr.Body.String())
	}

	// Air-gap strict rejects missing sha256 digest -> 400
	unpinnedPayload, _ := json.Marshal(map[string]any{
		"release_version": "v2.0.0-unpinned",
		"helm_chart":      "vipro-vpn-airgap",
		"helm_version":    "2.0.0",
		"airgap_strict":   true,
		"images": []map[string]any{
			{
				"name":       "api",
				"registry":   "registry.sovereign.internal",
				"repository": "vipro/api",
				"tag":        "2.0.0",
			},
		},
	})
	if rr := doReq(mux, http.MethodPost, CanonicalRoute, tok, unpinnedPayload, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unpinned digest, got %d: %s", rr.Code, rr.Body.String())
	}

	// Air-gap strict rejects public external registry -> 400
	publicRegPayload, _ := json.Marshal(map[string]any{
		"release_version": "v2.0.0-pub",
		"helm_chart":      "vipro-vpn-airgap",
		"helm_version":    "2.0.0",
		"airgap_strict":   true,
		"images": []map[string]any{
			{
				"name":       "api",
				"registry":   "docker.io",
				"repository": "library/nginx",
				"tag":        "1.27",
				"digest":     "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
			},
		},
	})
	if rr := doReq(mux, http.MethodPost, CanonicalRoute, tok, publicRegPayload, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for public registry in airgap_strict mode, got %d: %s", rr.Code, rr.Body.String())
	}

	// Create with Idempotency-Key
	createBody := validCreatePayload("v2.1.0")
	idemHeaders := map[string]string{"Idempotency-Key": "idem-f31-001"}
	rrCreate := doReq(mux, http.MethodPost, CanonicalRoute, tok, createBody, idemHeaders)
	if rrCreate.Code != http.StatusCreated {
		t.Fatalf("expected 201 create, got %d: %s", rrCreate.Code, rrCreate.Body.String())
	}
	var createResp struct {
		Bundle     BundleRecord `json:"bundle"`
		CloudEvent CloudEvent   `json:"cloudevent"`
	}
	if err := json.Unmarshal(rrCreate.Body.Bytes(), &createResp); err != nil {
		t.Fatalf("unmarshal create: %v", err)
	}
	bundle := createResp.Bundle
	if !bundle.SignatureVerified || !svc.VerifyBundleSignature(bundle) {
		t.Fatalf("expected valid Ed25519 signature on created bundle")
	}
	if createResp.CloudEvent.Type != CloudEventType {
		t.Fatalf("unexpected cloudevent type %q", createResp.CloudEvent.Type)
	}
	// Tampering payload invalidates Ed25519 verification
	tampered := bundle
	tampered.ReleaseVersion = "v9.9.9-tampered"
	if svc.VerifyBundleSignature(tampered) {
		t.Fatalf("expected Ed25519 verification to fail on tampered bundle")
	}

	// Idempotent replay -> exact 201 with same bundle ID
	rrReplay := doReq(mux, http.MethodPost, CanonicalRoute, tok, createBody, idemHeaders)
	if rrReplay.Code != http.StatusCreated {
		t.Fatalf("expected 201 idempotent replay, got %d", rrReplay.Code)
	}
	if rrReplay.Header().Get("X-Idempotent-Replay") != "true" {
		t.Fatalf("expected X-Idempotent-Replay: true")
	}
	var replayResp struct {
		Bundle BundleRecord `json:"bundle"`
	}
	_ = json.Unmarshal(rrReplay.Body.Bytes(), &replayResp)
	if replayResp.Bundle.ID != bundle.ID {
		t.Fatalf("expected replayed bundle ID %s, got %s", bundle.ID, replayResp.Bundle.ID)
	}

	// Idempotency mismatch (same key, different payload) -> 409
	rrMismatch := doReq(mux, http.MethodPost, CanonicalRoute, tok, validCreatePayload("v2.1.1-diff"), idemHeaders)
	if rrMismatch.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency key payload mismatch, got %d: %s", rrMismatch.Code, rrMismatch.Body.String())
	}

	// GET by id and list
	rrGet := doReq(mux, http.MethodGet, CanonicalRoute+"/"+bundle.ID, tok, nil, nil)
	if rrGet.Code != http.StatusOK {
		t.Fatalf("expected 200 get by id, got %d", rrGet.Code)
	}
	rrList := doReq(mux, http.MethodGet, CanonicalRoute, tok, nil, nil)
	if rrList.Code != http.StatusOK || !strings.Contains(rrList.Body.String(), bundle.ID) {
		t.Fatalf("expected list to contain bundle %s, got %d: %s", bundle.ID, rrList.Code, rrList.Body.String())
	}

	// PATCH reconcile state machine: pending -> verified -> reconciled -> rolled_back
	patchVerified, _ := json.Marshal(map[string]any{"target_status": "verified", "version": 1, "note": "offline sbom verified"})
	rrPatch := doReq(mux, http.MethodPatch, CanonicalRoute+"/"+bundle.ID, tok, patchVerified, nil)
	if rrPatch.Code != http.StatusOK {
		t.Fatalf("expected 200 pending->verified, got %d: %s", rrPatch.Code, rrPatch.Body.String())
	}

	// Optimistic locking stale version -> 409
	rrStale := doReq(mux, http.MethodPatch, CanonicalRoute+"/"+bundle.ID, tok, patchVerified, nil)
	if rrStale.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale version, got %d: %s", rrStale.Code, rrStale.Body.String())
	}

	patchReconciled, _ := json.Marshal(map[string]any{"target_status": "reconciled", "version": 2, "note": "gitops promoted"})
	if rr := doReq(mux, http.MethodPatch, CanonicalRoute+"/"+bundle.ID, tok, patchReconciled, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 verified->reconciled, got %d: %s", rr.Code, rr.Body.String())
	}

	patchRollback, _ := json.Marshal(map[string]any{"target_status": "rolled_back", "version": 3, "note": "rollback drill"})
	if rr := doReq(mux, http.MethodPatch, CanonicalRoute+"/"+bundle.ID, tok, patchRollback, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 reconciled->rolled_back, got %d: %s", rr.Code, rr.Body.String())
	}

	// Soft-delete non-resurrection
	if rr := doReq(mux, http.MethodDelete, CanonicalRoute+"/"+bundle.ID, tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 delete, got %d: %s", rr.Code, rr.Body.String())
	}
	if rr := doReq(mux, http.MethodGet, CanonicalRoute+"/"+bundle.ID, tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after soft delete, got %d", rr.Code)
	}
	if rr := doReq(mux, http.MethodPatch, CanonicalRoute+"/"+bundle.ID, tok, patchRollback, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on PATCH after soft delete (no resurrection), got %d", rr.Code)
	}
	if rr := doReq(mux, http.MethodDelete, CanonicalRoute+"/"+bundle.ID, tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on repeat DELETE after soft delete, got %d", rr.Code)
	}
	rrListAfter := doReq(mux, http.MethodGet, CanonicalRoute, tok, nil, nil)
	if strings.Contains(rrListAfter.Body.String(), bundle.ID) {
		t.Fatalf("expected soft-deleted bundle %s excluded from list", bundle.ID)
	}
}

func TestCrossTenantIDOR_RateLimit_DegradedFallback_AndRestartPersistence(t *testing.T) {
	// Failing remote attestation server to trigger offline degraded fallback
	attestSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream unavailable", http.StatusServiceUnavailable)
	}))
	defer attestSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f31_persist.db")
	db, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("open bbolt: %v", err)
	}

	_, guard, _, mux := newTestEnvFromDB(t, db, Config{
		RateLimitPerSec:      0.5,
		RateLimitBurst:       3,
		AttestationURL:       attestSrv.URL,
		AllowLoopbackForTest: true,
	})

	tokA := issueToken(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueToken(t, guard, "tenant-b", "admin-b", "admin")

	// Tenant A creates a bundle
	rrCreate := doReq(mux, http.MethodPost, CanonicalRoute, tokA, validCreatePayload("v3.0.0"), nil)
	if rrCreate.Code != http.StatusCreated {
		t.Fatalf("expected 201 create for tenant-a, got %d: %s", rrCreate.Code, rrCreate.Body.String())
	}
	var created struct {
		Bundle BundleRecord `json:"bundle"`
	}
	_ = json.Unmarshal(rrCreate.Body.Bytes(), &created)
	id := created.Bundle.ID

	// Cross-tenant IDOR isolation: Tenant B cannot read, patch, or delete Tenant A's bundle
	if rr := doReq(mux, http.MethodGet, CanonicalRoute+"/"+id, tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}
	patchBody, _ := json.Marshal(map[string]any{"target_status": "verified", "version": 1})
	if rr := doReq(mux, http.MethodPatch, CanonicalRoute+"/"+id, tokB, patchBody, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant PATCH, got %d", rr.Code)
	}
	if rr := doReq(mux, http.MethodDelete, CanonicalRoute+"/"+id, tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant DELETE, got %d", rr.Code)
	}

	// Degraded offline fallback when remote attestation probe fails (tenant-a burst still has tokens)
	patchProbe, _ := json.Marshal(map[string]any{
		"target_status":     "verified",
		"version":           1,
		"probe_attestation": true,
		"note":              "verify with offline fallback",
	})
	rrFallback := doReq(mux, http.MethodPatch, CanonicalRoute+"/"+id, tokA, patchProbe, nil)
	if rrFallback.Code != http.StatusOK {
		t.Fatalf("expected 200 degraded offline fallback, got %d: %s", rrFallback.Code, rrFallback.Body.String())
	}
	var fbResp struct {
		Bundle               BundleRecord `json:"bundle"`
		DegradedFallbackUsed bool         `json:"degraded_fallback_used"`
		DegradedReason       string       `json:"degraded_reason"`
	}
	if err := json.Unmarshal(rrFallback.Body.Bytes(), &fbResp); err != nil {
		t.Fatalf("decode fallback response: %v", err)
	}
	if !fbResp.DegradedFallbackUsed || fbResp.DegradedReason != DegradedReasonProviderUnavailable {
		t.Fatalf("expected degraded_fallback_used=true and reason=%s, got %+v", DegradedReasonProviderUnavailable, fbResp)
	}

	// Rate limit 429 with Retry-After header (tenant-a burst exhausted)
	got429 := false
	for i := 0; i < 6; i++ {
		rr := doReq(mux, http.MethodGet, CanonicalRoute, tokA, nil, nil)
		if rr.Code == http.StatusTooManyRequests {
			if rr.Header().Get("Retry-After") == "" {
				t.Fatalf("expected Retry-After header on 429")
			}
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatalf("expected at least one 429 rate limit response")
	}

	// bbolt restart persistence: close and reopen database & service
	if err := db.Close(); err != nil {
		t.Fatalf("close db: %v", err)
	}
	reopenedDB, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("reopen bbolt: %v", err)
	}
	defer reopenedDB.Close()

	_, guard2, svc2, mux2 := newTestEnvFromDB(t, reopenedDB, Config{
		RateLimitPerSec: 10,
		RateLimitBurst:  20,
	})
	tokA2 := issueToken(t, guard2, "tenant-a", "admin-a", "admin")
	rrAfterRestart := doReq(mux2, http.MethodGet, CanonicalRoute+"/"+id, tokA2, nil, nil)
	if rrAfterRestart.Code != http.StatusOK {
		t.Fatalf("expected 200 after bbolt restart, got %d: %s", rrAfterRestart.Code, rrAfterRestart.Body.String())
	}
	var afterResp struct {
		Bundle        BundleRecord        `json:"bundle"`
		ReconcileLogs []ReconcileLogEntry `json:"reconcile_logs"`
	}
	if err := json.Unmarshal(rrAfterRestart.Body.Bytes(), &afterResp); err != nil {
		t.Fatalf("decode after restart response: %v", err)
	}
	if afterResp.Bundle.Status != "verified" || afterResp.Bundle.Version != 2 {
		t.Fatalf("expected persisted verified v2 bundle, got status=%s version=%d", afterResp.Bundle.Status, afterResp.Bundle.Version)
	}
	if !svc2.VerifyBundleSignature(afterResp.Bundle) {
		t.Fatalf("expected persisted Ed25519 signature to verify after restart")
	}
	if len(afterResp.ReconcileLogs) < 2 {
		t.Fatalf("expected at least 2 persisted reconcile log entries, got %d", len(afterResp.ReconcileLogs))
	}
}
