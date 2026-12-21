package f75_captcha_scorer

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

func newF75TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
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

func issueF75Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF75Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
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

func TestF75AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF75TestEnv(t, filepath.Join(t.TempDir(), "f75_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"exit_node_name":"exit-iad-01","exit_region":"us-east","cleanliness_score":82,"quarantine_threshold":70}`)
	if rr := doF75Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF75Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF75Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF75Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF75Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Tenant-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Tenant-Id, got %d", rr.Code)
	}
}

func TestF75CRUDHMACIdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF75TestEnv(t, filepath.Join(t.TempDir(), "f75_crud.db"), nil)
	defer db.Close()

	tok := issueF75Token(t, guard, "tenant-a", "ops-1", "operator")

	if rr := doF75Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"exit_node_name":"bad","exit_region":"ap-northeast","cleanliness_score":50,"quarantine_threshold":60}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid exit_region, got %d", rr.Code)
	}
	if rr := doF75Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"exit_node_name":"bad-score","exit_region":"eu-central","cleanliness_score":101,"quarantine_threshold":60}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid cleanliness_score, got %d", rr.Code)
	}
	if rr := doF75Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"exit_node_name":"bad-thresh","exit_region":"jp-tokyo","cleanliness_score":50,"quarantine_threshold":-1}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid quarantine_threshold, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"score-01","exit_node_name":"exit-fra-01","exit_region":"eu-central","cleanliness_score":45,"quarantine_threshold":70}`)
	rr := doF75Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f75-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created ExitNodeCaptchaScore
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created score: %v", err)
	}
	if created.ExitRegion != "eu-central" || created.CleanlinessScore != 45 || created.QuarantineThreshold != 70 || !created.Quarantined {
		t.Fatalf("unexpected created score fields: %+v", created)
	}
	if !svc.VerifyScoreSignature(created) {
		t.Fatalf("expected valid HMAC-SHA256 score signature")
	}

	tampered := created
	tampered.CleanlinessScore = 95
	if svc.VerifyScoreSignature(tampered) {
		t.Fatalf("expected tampered score signature verification to fail")
	}

	rr = doF75Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f75-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"score-02","exit_node_name":"exit-bom-01","exit_region":"ap-south","cleanliness_score":88,"quarantine_threshold":60}`)
	if rr := doF75Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f75-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	if rr := doF75Req(mux, http.MethodGet, AliasRoute+"/score-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	rr = doF75Req(mux, http.MethodPatch, CanonicalRoute+"/score-01", tok, []byte(`{"version":1,"cleanliness_score":85}`), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	var patched ExitNodeCaptchaScore
	if err := json.Unmarshal(rr.Body.Bytes(), &patched); err != nil {
		t.Fatalf("unmarshal patched score: %v", err)
	}
	if patched.Quarantined || patched.CleanlinessScore != 85 || !svc.VerifyScoreSignature(patched) {
		t.Fatalf("expected quarantined=false with valid signature after PATCH, got %+v", patched)
	}
	if rr := doF75Req(mux, http.MethodPatch, CanonicalRoute+"/score-01", tok, []byte(`{"version":1,"exit_node_name":"stale"}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	if rr := doF75Req(mux, http.MethodDelete, CanonicalRoute+"/score-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF75Req(mux, http.MethodGet, CanonicalRoute+"/score-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF75Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF75IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer probeSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f75_persist.db")
	_, mux, guard, db := newF75TestEnv(t, dbPath, nil)
	tokA := issueF75Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF75Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"exit_node_name":"ssrf","exit_region":"us-east","cleanliness_score":50,"quarantine_threshold":60,"reputation_probe_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF75Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":                   "score-persist",
		"exit_node_name":       "exit-nrt-01",
		"exit_region":          "jp-tokyo",
		"cleanliness_score":    62,
		"quarantine_threshold": 65,
		"reputation_probe_url": probeSrv.URL + "/reputation",
	})
	if rr := doF75Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF75Req(mux, http.MethodGet, CanonicalRoute+"/score-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF75Req(mux, http.MethodPost, CanonicalRoute+"/score-persist/probe", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded probe, got %d", rr.Code)
	}
	var pr probeResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &pr); err != nil {
		t.Fatalf("unmarshal probe response: %v", err)
	}
	if !pr.DegradedFallbackUsed || pr.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, pr)
	}

	_ = db.Close()
	_, mux2, guard2, db2 := newF75TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF75Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF75Req(mux2, http.MethodGet, CanonicalRoute+"/score-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded ExitNodeCaptchaScore
	if err := json.Unmarshal(rr.Body.Bytes(), &reloaded); err != nil {
		t.Fatalf("unmarshal reloaded score: %v", err)
	}
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF75TestEnv(t, filepath.Join(t.TempDir(), "f75_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF75Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF75Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF75Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF75Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
