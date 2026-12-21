package f74_iot_robotics_overlay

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

func newF74TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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
	priv := ed25519.NewKeyFromSeed([]byte("74747474747474747474747474747474"))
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

func issueF74Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF74Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF74AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF74TestEnv(t, filepath.Join(t.TempDir(), "f74_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"fleet_name":"warehouse-amr-alpha","fleet_class":"amr_robot","heartbeat_ms":500,"max_peers":250}`)
	if rr := doF74Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF74Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF74Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF74Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF74Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Tenant-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Tenant-Id, got %d", rr.Code)
	}
}

func TestF74CRUDEd25519IdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF74TestEnv(t, filepath.Join(t.TempDir(), "f74_crud.db"), nil)
	defer db.Close()

	tok := issueF74Token(t, guard, "tenant-a", "ops-1", "operator")

	if rr := doF74Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"fleet_name":"bad-class","fleet_class":"submarine","heartbeat_ms":500,"max_peers":10}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid fleet_class, got %d", rr.Code)
	}
	if rr := doF74Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"fleet_name":"bad-hb","fleet_class":"drone","heartbeat_ms":50,"max_peers":10}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid heartbeat_ms, got %d", rr.Code)
	}
	if rr := doF74Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"fleet_name":"bad-peers","fleet_class":"drone","heartbeat_ms":500,"max_peers":60000}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid max_peers, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"rfo-01","fleet_name":"dockyard-drone-west","fleet_class":"drone","heartbeat_ms":1000,"max_peers":500}`)
	rr := doF74Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f74-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created RoboticsFleetOverlay
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	if len(created.ManifestDigest) != 64 || !svc.VerifyOverlayManifest(created) {
		t.Fatalf("expected valid manifest digest and Ed25519 signature")
	}

	rr = doF74Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f74-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"rfo-02","fleet_name":"factory-plc-east","fleet_class":"plc_gateway","heartbeat_ms":2000,"max_peers":100}`)
	if rr := doF74Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f74-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	if rr := doF74Req(mux, http.MethodGet, AliasRoute+"/rfo-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF74Req(mux, http.MethodPatch, CanonicalRoute+"/rfo-01", tok, []byte(`{"version":1,"fleet_class":"sensor_hub","heartbeat_ms":2500,"max_peers":1200}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF74Req(mux, http.MethodPatch, CanonicalRoute+"/rfo-01", tok, []byte(`{"version":1,"heartbeat_ms":3000}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	if rr := doF74Req(mux, http.MethodDelete, CanonicalRoute+"/rfo-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF74Req(mux, http.MethodGet, CanonicalRoute+"/rfo-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF74Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF74IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer probeSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f74_persist.db")
	_, mux, guard, db := newF74TestEnv(t, dbPath, nil)
	tokA := issueF74Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF74Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"fleet_name":"ssrf-test","fleet_class":"plc_gateway","heartbeat_ms":500,"max_peers":50,"broker_probe_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF74Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":               "rfo-persist",
		"fleet_name":       "persist-robotics-fleet",
		"fleet_class":      FleetClassAMRRobot,
		"heartbeat_ms":     750,
		"max_peers":        1000,
		"broker_probe_url": probeSrv.URL + "/broker",
	})
	if rr := doF74Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF74Req(mux, http.MethodGet, CanonicalRoute+"/rfo-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF74Req(mux, http.MethodPost, CanonicalRoute+"/rfo-persist/probe", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded probe, got %d", rr.Code)
	}
	var pr probeResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &pr)
	if !pr.DegradedFallbackUsed || pr.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, pr)
	}

	_ = db.Close()
	_, mux2, guard2, db2 := newF74TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF74Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF74Req(mux2, http.MethodGet, CanonicalRoute+"/rfo-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded RoboticsFleetOverlay
	_ = json.Unmarshal(rr.Body.Bytes(), &reloaded)
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF74TestEnv(t, filepath.Join(t.TempDir(), "f74_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF74Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF74Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF74Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF74Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
