package f60_byo_cloud_relay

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

func testEd25519KeyPair() (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := []byte("0123456789abcdef0123456789abcdef")
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return pub, priv
}

func newF60TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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
	pub, priv := testEd25519KeyPair()
	svc, err := NewService(Config{
		DB:                   db,
		Guard:                guard,
		EncryptionKey:        []byte("11223344556677889900aabbccddeeff"),
		SigningPrivateKey:    priv,
		SigningPublicKey:     pub,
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

func issueF60Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF60Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF60AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF60TestEnv(t, filepath.Join(t.TempDir(), "f60_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"relay_name":"eu-relay-1","cloud_provider":"hetzner","region":"fsn1","instance_type":"cx22","bootstrap_token":"boot-secret-1"}`)
	if rr := doF60Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF60Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF60Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF60Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF60Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Tenant-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Tenant-Id, got %d", rr.Code)
	}
}

func TestF60CRUDAESGCMEd25519IdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF60TestEnv(t, filepath.Join(t.TempDir(), "f60_crud.db"), nil)
	defer db.Close()

	tok := issueF60Token(t, guard, "tenant-a", "ops-1", "operator")

	badProvider := []byte(`{"relay_name":"bad","cloud_provider":"oracle","region":"us-east-1","instance_type":"small","bootstrap_token":"k"}`)
	if rr := doF60Req(mux, http.MethodPost, CanonicalRoute, tok, badProvider, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid cloud_provider, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"byo-01","relay_name":"relay-aws-eu","cloud_provider":"aws","region":"eu-central-1","instance_type":"t3.micro","bootstrap_token":"aws-bootstrap-tok-01"}`)
	rr := doF60Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f60-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created BYOCloudRelay
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created: %v", err)
	}
	if !svc.VerifyRelayManifest(created) {
		t.Fatalf("expected valid Ed25519 manifest signature")
	}
	tampered := created
	tampered.Region = "ap-south-1"
	if svc.VerifyRelayManifest(tampered) {
		t.Fatalf("expected Ed25519 manifest verification to fail on tampered relay")
	}
	plain, err := svc.DecryptBootstrapToken(created)
	if err != nil || plain != "aws-bootstrap-tok-01" {
		t.Fatalf("expected decrypted bootstrap token match, got %q err=%v", plain, err)
	}

	rr = doF60Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f60-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"byo-02","relay_name":"relay-gcp","cloud_provider":"gcp","region":"us-central1","instance_type":"e2-micro","bootstrap_token":"gcp-tok"}`)
	if rr := doF60Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f60-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	if rr := doF60Req(mux, http.MethodGet, AliasRoute+"/byo-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF60Req(mux, http.MethodPatch, CanonicalRoute+"/byo-01", tok, []byte(`{"version":1,"instance_type":"t3.small"}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF60Req(mux, http.MethodPatch, CanonicalRoute+"/byo-01", tok, []byte(`{"version":1,"instance_type":"t3.medium"}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	if rr := doF60Req(mux, http.MethodDelete, CanonicalRoute+"/byo-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF60Req(mux, http.MethodGet, CanonicalRoute+"/byo-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF60Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF60IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	cloudSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer cloudSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f60_persist.db")
	_, mux, guard, db := newF60TestEnv(t, dbPath, nil)
	tokA := issueF60Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF60Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"relay_name":"ssrf","cloud_provider":"digitalocean","region":"nyc1","instance_type":"s-1vcpu-1gb","bootstrap_token":"k","cloud_api_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF60Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":              "byo-persist",
		"relay_name":      "persist-relay",
		"cloud_provider":  "azure",
		"region":          "westeurope",
		"instance_type":   "Standard_B1s",
		"bootstrap_token": "persist-boot-tok",
		"cloud_api_url":   cloudSrv.URL + "/provision",
	})
	if rr := doF60Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF60Req(mux, http.MethodGet, CanonicalRoute+"/byo-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF60Req(mux, http.MethodPost, CanonicalRoute+"/byo-persist/provision", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded provision probe, got %d", rr.Code)
	}
	var pr provisionResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &pr); err != nil {
		t.Fatalf("unmarshal provision response: %v", err)
	}
	if !pr.DegradedFallbackUsed || pr.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, pr)
	}

	_ = db.Close()
	svc2, mux2, guard2, db2 := newF60TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF60Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF60Req(mux2, http.MethodGet, CanonicalRoute+"/byo-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded BYOCloudRelay
	if err := json.Unmarshal(rr.Body.Bytes(), &reloaded); err != nil {
		t.Fatalf("unmarshal reloaded: %v", err)
	}
	if !reloaded.DegradedFallbackUsed || reloaded.LastProvisionCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}
	if !svc2.VerifyRelayManifest(reloaded) {
		t.Fatalf("expected valid Ed25519 manifest signature after reopen")
	}

	_, rlMux, rlGuard, rlDB := newF60TestEnv(t, filepath.Join(t.TempDir(), "f60_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF60Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF60Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF60Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF60Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
