package f70_compliance_geofence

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

func newF70TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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
	priv := ed25519.NewKeyFromSeed([]byte("70707070707070707070707070707070"))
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

func issueF70Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF70Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF70AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF70TestEnv(t, filepath.Join(t.TempDir(), "f70_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"policy_name":"eu-gdpr-strict","framework":"gdpr","allowed_region":"eu-only","block_on_drift":true}`)
	if rr := doF70Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF70Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF70Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF70Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF70Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Tenant-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Tenant-Id, got %d", rr.Code)
	}
}

func TestF70CRUDEd25519IdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF70TestEnv(t, filepath.Join(t.TempDir(), "f70_crud.db"), nil)
	defer db.Close()

	tok := issueF70Token(t, guard, "tenant-a", "ops-1", "operator")

	if rr := doF70Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"policy_name":"bad-fw","framework":"pci","allowed_region":"eu-only","block_on_drift":true}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid framework, got %d", rr.Code)
	}
	if rr := doF70Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"policy_name":"bad-reg","framework":"gdpr","allowed_region":"mars-only","block_on_drift":true}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid region, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"cgf-01","policy_name":"eu-gdpr-fence","framework":"gdpr","allowed_region":"eu-only","block_on_drift":true}`)
	rr := doF70Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f70-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created ComplianceGeofencePolicy
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	if len(created.ManifestDigest) != 64 || !svc.VerifyPolicyManifest(created) {
		t.Fatalf("expected valid manifest digest and Ed25519 signature")
	}

	rr = doF70Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f70-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"cgf-02","policy_name":"us-hipaa-fence","framework":"hipaa","allowed_region":"us-only","block_on_drift":false}`)
	if rr := doF70Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f70-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	if rr := doF70Req(mux, http.MethodGet, AliasRoute+"/cgf-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF70Req(mux, http.MethodPatch, CanonicalRoute+"/cgf-01", tok, []byte(`{"version":1,"allowed_region":"global-strict","block_on_drift":false}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF70Req(mux, http.MethodPatch, CanonicalRoute+"/cgf-01", tok, []byte(`{"version":1,"allowed_region":"us-only"}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	if rr := doF70Req(mux, http.MethodDelete, CanonicalRoute+"/cgf-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF70Req(mux, http.MethodGet, CanonicalRoute+"/cgf-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF70Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF70IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer probeSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f70_persist.db")
	_, mux, guard, db := newF70TestEnv(t, dbPath, nil)
	tokA := issueF70Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF70Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"policy_name":"ssrf-test","framework":"fedramp","allowed_region":"us-only","block_on_drift":true,"geoip_probe_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF70Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":              "cgf-persist",
		"policy_name":     "persist-geofence",
		"framework":       FrameworkSOC2,
		"allowed_region":  RegionAPACOnly,
		"block_on_drift":  true,
		"geoip_probe_url": probeSrv.URL + "/geoip",
	})
	if rr := doF70Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF70Req(mux, http.MethodGet, CanonicalRoute+"/cgf-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF70Req(mux, http.MethodPost, CanonicalRoute+"/cgf-persist/probe", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded probe, got %d", rr.Code)
	}
	var pr probeResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &pr)
	if !pr.DegradedFallbackUsed || pr.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, pr)
	}

	_ = db.Close()
	_, mux2, guard2, db2 := newF70TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF70Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF70Req(mux2, http.MethodGet, CanonicalRoute+"/cgf-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded ComplianceGeofencePolicy
	_ = json.Unmarshal(rr.Body.Bytes(), &reloaded)
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF70TestEnv(t, filepath.Join(t.TempDir(), "f70_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF70Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF70Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF70Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF70Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
