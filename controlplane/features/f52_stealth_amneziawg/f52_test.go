package f52_stealth_amneziawg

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

func newF52TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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

func issueF52Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF52Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF52AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF52TestEnv(t, filepath.Join(t.TempDir(), "f52_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"profile_name":"awg-1","junk_packet_count":5,"junk_min_bytes":64,"junk_max_bytes":512,"obfs_key":"obfs-secret"}`)
	if rr := doF52Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF52Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF52Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF52Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF52Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Tenant-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Tenant-Id, got %d", rr.Code)
	}
}

func TestF52CRUDAESGCMHMACIdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF52TestEnv(t, filepath.Join(t.TempDir(), "f52_crud.db"), nil)
	defer db.Close()

	tok := issueF52Token(t, guard, "tenant-a", "ops-1", "operator")

	if rr := doF52Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"profile_name":"bad","junk_packet_count":0,"junk_min_bytes":64,"junk_max_bytes":32,"obfs_key":"k"}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid junk params, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"awg-01","profile_name":"dpi-bypass-eu","junk_packet_count":8,"junk_min_bytes":64,"junk_max_bytes":1024,"obfs_key":"amnezia-obfs-key-01"}`)
	rr := doF52Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f52-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created StealthProfile
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	if !svc.VerifyProfileSignature(created) {
		t.Fatalf("expected valid HMAC-SHA256 signature")
	}
	plain, err := svc.DecryptObfsKey(created)
	if err != nil || plain != "amnezia-obfs-key-01" {
		t.Fatalf("expected decrypted obfs key match, got %q err=%v", plain, err)
	}

	rr = doF52Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f52-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"awg-02","profile_name":"other","junk_packet_count":4,"junk_min_bytes":32,"junk_max_bytes":128,"obfs_key":"k2"}`)
	if rr := doF52Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f52-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	if rr := doF52Req(mux, http.MethodGet, AliasRoute+"/awg-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF52Req(mux, http.MethodPatch, CanonicalRoute+"/awg-01", tok, []byte(`{"version":1,"junk_packet_count":12}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF52Req(mux, http.MethodPatch, CanonicalRoute+"/awg-01", tok, []byte(`{"version":1,"junk_packet_count":16}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	if rr := doF52Req(mux, http.MethodDelete, CanonicalRoute+"/awg-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF52Req(mux, http.MethodGet, CanonicalRoute+"/awg-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF52Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF52IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	dpiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer dpiSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f52_persist.db")
	_, mux, guard, db := newF52TestEnv(t, dbPath, nil)
	tokA := issueF52Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF52Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"profile_name":"ssrf","junk_packet_count":5,"junk_min_bytes":64,"junk_max_bytes":512,"obfs_key":"k","dpi_probe_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF52Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":                "awg-persist",
		"profile_name":      "persist-stealth",
		"junk_packet_count": 6,
		"junk_min_bytes":    64,
		"junk_max_bytes":    512,
		"obfs_key":          "persist-obfs-key",
		"dpi_probe_url":     dpiSrv.URL + "/dpi",
	})
	if rr := doF52Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF52Req(mux, http.MethodGet, CanonicalRoute+"/awg-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF52Req(mux, http.MethodPost, CanonicalRoute+"/awg-persist/probe", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded probe, got %d", rr.Code)
	}
	var pr probeResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &pr)
	if !pr.DegradedFallbackUsed || pr.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, pr)
	}

	_ = db.Close()
	_, mux2, guard2, db2 := newF52TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF52Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF52Req(mux2, http.MethodGet, CanonicalRoute+"/awg-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded StealthProfile
	_ = json.Unmarshal(rr.Body.Bytes(), &reloaded)
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF52TestEnv(t, filepath.Join(t.TempDir(), "f52_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF52Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF52Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF52Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF52Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
