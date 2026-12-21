package f50_multihop_exit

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

func newF50TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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

func issueF50Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF50Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF50AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF50TestEnv(t, filepath.Join(t.TempDir(), "f50_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"chain_name":"eu-privacy-hop","entry_country":"CH","exit_country":"IS","protocol":"wireguard","ram_only_attested":true,"overhead_ms":18,"hop_tunnel_key":"nested-wg-private-key"}`)
	if rr := doF50Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF50Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF50Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF50Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF50Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Actor-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Actor-Id, got %d", rr.Code)
	}
}

func TestF50CRUDAESGCMHMACIdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF50TestEnv(t, filepath.Join(t.TempDir(), "f50_crud.db"), nil)
	defer db.Close()

	tok := issueF50Token(t, guard, "tenant-a", "ops-1", "operator")

	// Distinct entry_country != exit_country enforcement -> 400
	sameCountry := []byte(`{"chain_name":"same-hop","entry_country":"DE","exit_country":"DE","protocol":"amneziawg","ram_only_attested":true,"overhead_ms":12,"hop_tunnel_key":"k1"}`)
	if rr := doF50Req(mux, http.MethodPost, CanonicalRoute, tok, sameCountry, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when entry_country == exit_country, got %d", rr.Code)
	}

	// Valid create
	createBody := []byte(`{"id":"chain-01","chain_name":"ch-is-amnezia","entry_country":"CH","exit_country":"IS","protocol":"amneziawg","ram_only_attested":true,"overhead_ms":24,"hop_tunnel_key":"super-secret-nested-hop-key"}`)
	rr := doF50Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f50-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created MultiHopChain
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created: %v", err)
	}
	if !svc.VerifyChainSignature(created) {
		t.Fatalf("expected valid HMAC-SHA256 chain signature")
	}
	plainKey, err := svc.DecryptHopTunnelKey(created)
	if err != nil || plainKey != "super-secret-nested-hop-key" {
		t.Fatalf("expected decrypted hop tunnel key match, got %q err=%v", plainKey, err)
	}

	// Idempotency replay -> 201 with X-Idempotency-Replay: true
	rr = doF50Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f50-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}

	// Idempotency payload mismatch -> 409
	diffBody := []byte(`{"id":"chain-02","chain_name":"other","entry_country":"NL","exit_country":"SE","protocol":"wireguard","ram_only_attested":false,"overhead_ms":10,"hop_tunnel_key":"other-key"}`)
	if rr := doF50Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f50-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	// Alias GET -> 200
	if rr := doF50Req(mux, http.MethodGet, AliasRoute+"/chain-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}

	// Optimistic lock PATCH v1 -> 200, stale v1 -> 409
	if rr := doF50Req(mux, http.MethodPatch, CanonicalRoute+"/chain-01", tok, []byte(`{"version":1,"overhead_ms":30}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF50Req(mux, http.MethodPatch, CanonicalRoute+"/chain-01", tok, []byte(`{"version":1,"overhead_ms":45}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	// Cascading soft-delete & non-resurrection
	if rr := doF50Req(mux, http.MethodDelete, CanonicalRoute+"/chain-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF50Req(mux, http.MethodGet, CanonicalRoute+"/chain-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF50Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF50IDORSSRFDegradedFailoverPersistenceAndRateLimit(t *testing.T) {
	exitSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer exitSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f50_persist.db")
	_, mux, guard, db := newF50TestEnv(t, dbPath, nil)
	tokA := issueF50Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF50Token(t, guard, "tenant-b", "admin-b", "admin")

	// SSRF blocked -> 400
	ssrf := []byte(`{"chain_name":"ssrf","entry_country":"CH","exit_country":"IS","protocol":"wireguard","ram_only_attested":true,"overhead_ms":15,"hop_tunnel_key":"sec","exit_probe_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF50Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":                "chain-persist",
		"chain_name":        "ch-is-persist",
		"entry_country":     "CH",
		"exit_country":      "IS",
		"protocol":          "wireguard",
		"ram_only_attested": true,
		"overhead_ms":       20,
		"hop_tunnel_key":    "persist-nested-key",
		"exit_probe_url":    exitSrv.URL + "/healthz",
	})
	if rr := doF50Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	// Cross-tenant IDOR -> 404
	if rr := doF50Req(mux, http.MethodGet, CanonicalRoute+"/chain-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	// Sub-second degraded failover -> 200 with CORE50_PROVIDER_UNAVAILABLE and failover_single_hop
	rr := doF50Req(mux, http.MethodPost, CanonicalRoute+"/chain-persist/failover", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded failover, got %d", rr.Code)
	}
	var pr failoverProbeResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &pr); err != nil {
		t.Fatalf("unmarshal failover response: %v", err)
	}
	if !pr.DegradedFailoverUsed || pr.FallbackCode != ErrCodeProviderUnavailable || pr.ChainState != ChainStateFailoverSingleHop {
		t.Fatalf("expected degraded failover %s / %s, got %+v", ErrCodeProviderUnavailable, ChainStateFailoverSingleHop, pr)
	}
	if pr.ProbeLatencyMS >= 1000 {
		t.Fatalf("expected sub-second degraded failover, got %dms", pr.ProbeLatencyMS)
	}

	// bbolt close/reopen persistence check
	_ = db.Close()
	_, mux2, guard2, db2 := newF50TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF50Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF50Req(mux2, http.MethodGet, CanonicalRoute+"/chain-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded MultiHopChain
	if err := json.Unmarshal(rr.Body.Bytes(), &reloaded); err != nil {
		t.Fatalf("unmarshal reloaded: %v", err)
	}
	if !reloaded.DegradedFailoverUsed || reloaded.ChainState != ChainStateFailoverSingleHop {
		t.Fatalf("expected persisted failover_single_hop state, got %+v", reloaded)
	}

	// Rate limiting -> 429 with Retry-After
	_, rlMux, rlGuard, rlDB := newF50TestEnv(t, filepath.Join(t.TempDir(), "f50_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF50Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF50Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF50Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF50Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
