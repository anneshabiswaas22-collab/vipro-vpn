package f46_ebpf_vpc_gw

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

func newF46TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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

func issueF46Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF46Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF46AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF46TestEnv(t, filepath.Join(t.TempDir(), "f46_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"gateway_name":"vpc-gw-1","local_asn":65001,"peer_asn":65002,"vpc_cidr":"10.40.0.0/16","target_gbps":10,"bgp_secret":"bgp-md5-secret"}`)
	if rr := doF46Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF46Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF46Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF46Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF46Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Actor-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Actor-Id, got %d", rr.Code)
	}
}

func TestF46CRUDAESGCMHMACIdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF46TestEnv(t, filepath.Join(t.TempDir(), "f46_crud.db"), nil)
	defer db.Close()

	tok := issueF46Token(t, guard, "tenant-a", "ops-1", "operator")

	// Invalid CIDR -> 400
	if rr := doF46Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"gateway_name":"bad","local_asn":65001,"peer_asn":65002,"vpc_cidr":"not-a-cidr","target_gbps":10,"bgp_secret":"sec"}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid CIDR, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"gw-01","gateway_name":"aws-eu-xdp","local_asn":65010,"peer_asn":64512,"vpc_cidr":"10.50.0.0/16","datapath_mode":"ebpf_xdp","target_gbps":10,"bgp_secret":"my-bgp-session-key"}`)
	rr := doF46Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f46-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created VPCPeeringGateway
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	if !svc.VerifyRouteSignature(created) {
		t.Fatalf("expected valid HMAC-SHA256 route signature")
	}
	plainSecret, err := svc.DecryptBGPSecret(created)
	if err != nil || plainSecret != "my-bgp-session-key" {
		t.Fatalf("expected decrypted BGP secret match, got %q err=%v", plainSecret, err)
	}

	rr = doF46Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f46-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"gw-02","gateway_name":"other","local_asn":65011,"peer_asn":64512,"vpc_cidr":"10.60.0.0/16","target_gbps":20,"bgp_secret":"other"}`)
	if rr := doF46Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f46-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	if rr := doF46Req(mux, http.MethodGet, AliasRoute+"/gw-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF46Req(mux, http.MethodPatch, CanonicalRoute+"/gw-01", tok, []byte(`{"version":1,"target_gbps":25}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF46Req(mux, http.MethodPatch, CanonicalRoute+"/gw-01", tok, []byte(`{"version":1,"target_gbps":40}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	if rr := doF46Req(mux, http.MethodDelete, CanonicalRoute+"/gw-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF46Req(mux, http.MethodGet, CanonicalRoute+"/gw-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF46Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF46IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	gwSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer gwSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f46_persist.db")
	_, mux, guard, db := newF46TestEnv(t, dbPath, nil)
	tokA := issueF46Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF46Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"gateway_name":"ssrf","local_asn":65001,"peer_asn":65002,"vpc_cidr":"10.70.0.0/16","target_gbps":10,"bgp_secret":"sec","gateway_probe_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF46Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":                "gw-persist",
		"gateway_name":      "xdp-persist",
		"local_asn":         65001,
		"peer_asn":          65002,
		"vpc_cidr":          "10.80.0.0/16",
		"target_gbps":       10,
		"bgp_secret":        "persist-secret",
		"gateway_probe_url": gwSrv.URL + "/healthz",
	})
	if rr := doF46Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF46Req(mux, http.MethodGet, CanonicalRoute+"/gw-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF46Req(mux, http.MethodPost, CanonicalRoute+"/gw-persist/probe", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded probe, got %d", rr.Code)
	}
	var pr gatewayProbeResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &pr)
	if !pr.DegradedFallbackUsed || pr.FallbackCode != ErrCodeProviderUnavailable || pr.DatapathMode != ModeTUNFallback {
		t.Fatalf("expected degraded TUN fallback %s, got %+v", ErrCodeProviderUnavailable, pr)
	}

	_ = db.Close()
	_, mux2, guard2, db2 := newF46TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF46Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF46Req(mux2, http.MethodGet, CanonicalRoute+"/gw-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded VPCPeeringGateway
	_ = json.Unmarshal(rr.Body.Bytes(), &reloaded)
	if !reloaded.DegradedFallbackUsed || reloaded.DatapathMode != ModeTUNFallback {
		t.Fatalf("expected persisted TUN fallback state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF46TestEnv(t, filepath.Join(t.TempDir(), "f46_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF46Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF46Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF46Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF46Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
