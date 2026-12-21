package f45_derp_relays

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

func newF45TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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
		EncryptionKey:        []byte("11223344556677889900aabbccddeeff"),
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

func issueF45Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF45Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF45AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF45TestEnv(t, filepath.Join(t.TempDir(), "f45_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"region_code":"eu-west-1","anycast_hostname":"derp-eu.vipro.net","quic_port":443,"pow_difficulty":16,"p95_rtt_ms":18.4,"relay_status":"active","relay_auth_secret":"relay-secret-01"}`)
	if rr := doF45Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF45Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF45Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF45Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF45Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Actor-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Actor-Id, got %d", rr.Code)
	}
}

func TestF45CRUDAESGCMHMACIdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF45TestEnv(t, filepath.Join(t.TempDir(), "f45_crud.db"), nil)
	defer db.Close()

	tok := issueF45Token(t, guard, "tenant-a", "ops-1", "operator")

	// Invalid pow_difficulty outside 8..28 -> 400
	badBody := []byte(`{"region_code":"ap-south-1","anycast_hostname":"derp-in.vipro.net","quic_port":443,"pow_difficulty":4,"p95_rtt_ms":22.0,"relay_status":"active","relay_auth_secret":"secret"}`)
	if rr := doF45Req(mux, http.MethodPost, CanonicalRoute, tok, badBody, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid pow_difficulty, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"derp-01","region_code":"eu-central-1","anycast_hostname":"derp-fra.vipro.net","quic_port":443,"pow_difficulty":18,"p95_rtt_ms":14.2,"relay_status":"active","relay_auth_secret":"super-secret-relay-key-01"}`)
	rr := doF45Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f45-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created DERPRelayNode
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created: %v", err)
	}
	if !svc.VerifyRelayMapSignature(created) {
		t.Fatalf("expected valid HMAC-SHA256 relay map signature")
	}
	plainSecret, err := svc.DecryptAuthSecret(created)
	if err != nil || plainSecret != "super-secret-relay-key-01" {
		t.Fatalf("expected decrypted relay auth secret match, got %q err=%v", plainSecret, err)
	}

	// Idempotency replay & 409 mismatch
	rr = doF45Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f45-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"derp-02","region_code":"us-east-1","anycast_hostname":"derp-iad.vipro.net","quic_port":443,"pow_difficulty":20,"p95_rtt_ms":25.0,"relay_status":"active","relay_auth_secret":"other-secret"}`)
	rr = doF45Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f45-1"})
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	// Alias route GET + optimistic lock PATCH
	if rr := doF45Req(mux, http.MethodGet, AliasRoute+"/derp-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF45Req(mux, http.MethodPatch, CanonicalRoute+"/derp-01", tok, []byte(`{"version":1,"pow_difficulty":22,"relay_status":"draining"}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF45Req(mux, http.MethodPatch, CanonicalRoute+"/derp-01", tok, []byte(`{"version":1,"pow_difficulty":24}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	// Soft-delete non-resurrection
	if rr := doF45Req(mux, http.MethodDelete, CanonicalRoute+"/derp-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF45Req(mux, http.MethodGet, CanonicalRoute+"/derp-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF45Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF45IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer healthSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f45_persist.db")
	_, mux, guard, db := newF45TestEnv(t, dbPath, nil)
	tokA := issueF45Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF45Token(t, guard, "tenant-b", "admin-b", "admin")

	// SSRF metadata block
	ssrf := []byte(`{"region_code":"us-west-2","anycast_hostname":"derp-ssrf.vipro.net","quic_port":443,"pow_difficulty":16,"p95_rtt_ms":10.0,"relay_status":"active","relay_auth_secret":"secret","health_probe_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF45Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":                "derp-persist",
		"region_code":       "ap-south-1",
		"anycast_hostname":  "derp-bom.vipro.net",
		"quic_port":         443,
		"pow_difficulty":    16,
		"p95_rtt_ms":        19.5,
		"relay_status":      "active",
		"relay_auth_secret": "persist-relay-secret",
		"health_probe_url":  healthSrv.URL,
	})
	if rr := doF45Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rr.Code, rr.Body.String())
	}

	// Cross-tenant IDOR
	if rr := doF45Req(mux, http.MethodGet, CanonicalRoute+"/derp-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	// Probe degraded fallback
	rr := doF45Req(mux, http.MethodPost, CanonicalRoute+"/derp-persist/probe", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded probe, got %d", rr.Code)
	}
	var pr probeResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &pr)
	if !pr.DegradedFallbackUsed || pr.FallbackCode != ErrCodeProviderUnavailable || pr.RelayStatus != RelayStatusDegraded {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, pr)
	}

	// Reopen bbolt persistence check
	_ = db.Close()
	_, mux2, guard2, db2 := newF45TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF45Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF45Req(mux2, http.MethodGet, CanonicalRoute+"/derp-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded DERPRelayNode
	_ = json.Unmarshal(rr.Body.Bytes(), &reloaded)
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable || reloaded.RelayStatus != RelayStatusDegraded {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	// Rate limit 429
	_, rlMux, rlGuard, rlDB := newF45TestEnv(t, filepath.Join(t.TempDir(), "f45_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF45Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF45Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF45Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF45Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
