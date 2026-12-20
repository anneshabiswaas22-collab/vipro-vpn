package f29_voice_tts

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"go.etcd.io/bbolt"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
)

type testEnv struct {
	db      *bbolt.DB
	dbPath  string
	guard   *auth.Guard
	svc     *Service
	handler http.Handler
	secret  []byte
}

func newTestEnv(t *testing.T, providerURL string, allowLoopback bool, limiter *ratelimit.Limiter) *testEnv {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "f29.db")
	db, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("open bbolt: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	secret := []byte("f29-test-master-secret-32-bytes!!")
	guard, err := auth.NewGuard(db, secret)
	if err != nil {
		t.Fatalf("new guard: %v", err)
	}

	svc, err := NewService(Config{
		DB:              db,
		Guard:           guard,
		SigningKey:      secret,
		ProviderURL:     providerURL,
		AllowLoopback:   allowLoopback,
		Limiter:         limiter,
		ProviderTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("new service: %v", err)
	}

	return &testEnv{
		db:      db,
		dbPath:  dbPath,
		guard:   guard,
		svc:     svc,
		handler: svc.Handler(),
		secret:  secret,
	}
}

func (e *testEnv) token(t *testing.T, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := e.guard.IssueSessionToken(auth.Principal{
		TenantID: tenantID,
		ActorID:  actorID,
		Roles:    roles,
	}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doReq(handler http.Handler, method, path, tok string, body any, extraHeaders map[string]string) *httptest.ResponseRecorder {
	var reader *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

// Tier 1: Auth fail-closed 401, RBAC 403, and spoofed header rejection.
func TestTier1_AuthRBACAndSpoofedHeaders(t *testing.T) {
	env := newTestEnv(t, "", false, nil)

	// Missing auth -> 401
	rec := doReq(env.handler, http.MethodGet, CanonicalRoute, "", nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on missing auth, got %d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", rec.Header().Get("Cache-Control"))
	}

	// Spoofed identity header without valid token -> 401
	rec = doReq(env.handler, http.MethodPost, AliasRoute, "", CreateSessionRequest{
		Locale:    "en-US",
		InputText: "hello vpn",
	}, map[string]string{
		"X-Tenant-Id": "evil-tenant",
		"X-Actor-Id":  "evil-actor",
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed header, got %d body=%s", rec.Code, rec.Body.String())
	}

	// Viewer role cannot POST -> 403
	viewerTok := env.token(t, "tenant-a", "viewer-1", "viewer")
	rec = doReq(env.handler, http.MethodPost, CanonicalRoute, viewerTok, CreateSessionRequest{
		Locale:    "en-US",
		InputText: "viewer cannot write",
	}, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d body=%s", rec.Code, rec.Body.String())
	}

	// Viewer role can GET -> 200
	rec = doReq(env.handler, http.MethodGet, CanonicalRoute, viewerTok, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for viewer GET, got %d body=%s", rec.Code, rec.Body.String())
	}
}

// Tier 2: Full CRUD, VAD/Opus chunking, voice command intent, idempotency replay & 409, optimistic lock 409, soft-delete non-resurrection.
func TestTier2_CRUDVADOpusIdempotencyAndLocking(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	env := newTestEnv(t, srv.URL, true, nil)
	tok := env.token(t, "tenant-a", "op-1", "operator")

	// Reject unsupported locale
	bad := doReq(env.handler, http.MethodPost, CanonicalRoute, tok, CreateSessionRequest{
		Locale:    "xx-YY",
		InputText: "invalid locale",
	}, nil)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsupported locale, got %d", bad.Code)
	}

	// Create session via alias route with Idempotency-Key
	createPayload := CreateSessionRequest{
		Locale:            "hi-IN",
		InputText:         "Namaste, connecting your secure VPN tunnel across encrypted edge nodes now.",
		Codec:             CodecOpus24,
		FrameDurationMs:   20,
		VADThreshold:      0.55,
		SilenceDurationMs: 500,
		Transcript:        "Please switch region to mumbai",
	}
	idemHeaders := map[string]string{"Idempotency-Key": "idem-f29-create-1"}

	rec := doReq(env.handler, http.MethodPost, AliasRoute, tok, createPayload, idemHeaders)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on create, got %d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store")
	}

	var created AudioMediaSession
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created: %v", err)
	}
	if created.Locale != "hi-IN" || created.Codec != CodecOpus24 || created.SampleRateHz != 24000 {
		t.Fatalf("unexpected audio metadata: %+v", created)
	}
	if created.VAD.Engine != "silero-vad-v5" || !created.VAD.EndpointReached {
		t.Fatalf("unexpected VAD metadata: %+v", created.VAD)
	}
	if created.ChunkCount == 0 || len(created.Chunks) != created.ChunkCount {
		t.Fatalf("expected chunks > 0, got %d", created.ChunkCount)
	}
	if !env.svc.VerifyChunkReceipt(created.SessionID, created.TenantID, created.Locale, created.Chunks[0]) {
		t.Fatalf("failed HMAC-SHA256 chunk receipt verification")
	}
	if created.ProviderStatus != ProviderDelivered || created.DegradedFallbackUsed {
		t.Fatalf("expected live OWN-09 delivery, got status=%s degraded=%v", created.ProviderStatus, created.DegradedFallbackUsed)
	}
	if len(created.Commands) != 1 || created.Commands[0].Intent != "switch_region" || created.Commands[0].TargetRegion != "mumbai" {
		t.Fatalf("unexpected voice command parsing: %+v", created.Commands)
	}

	// Idempotent replay -> same 201 + same session_id + X-Idempotent-Replay: true
	replay := doReq(env.handler, http.MethodPost, AliasRoute, tok, createPayload, idemHeaders)
	if replay.Code != http.StatusCreated || replay.Header().Get("X-Idempotent-Replay") != "true" {
		t.Fatalf("expected idempotent replay 201, got %d header=%q", replay.Code, replay.Header().Get("X-Idempotent-Replay"))
	}
	var replayed AudioMediaSession
	_ = json.Unmarshal(replay.Body.Bytes(), &replayed)
	if replayed.SessionID != created.SessionID {
		t.Fatalf("replayed session_id mismatch: %s vs %s", replayed.SessionID, created.SessionID)
	}

	// Idempotency key reused with different payload -> 409
	mismatch := doReq(env.handler, http.MethodPost, AliasRoute, tok, CreateSessionRequest{
		Locale:    "ja-JP",
		InputText: "different payload",
	}, idemHeaders)
	if mismatch.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", mismatch.Code)
	}

	// Additional voice command endpoint
	cmdRec := doReq(env.handler, http.MethodPost, CanonicalRoute+"/"+created.SessionID+"/commands", tok, VoiceCommandRequest{
		Transcript:    "check status latency",
		VADEndpointMs: 420,
	}, nil)
	if cmdRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on command creation, got %d body=%s", cmdRec.Code, cmdRec.Body.String())
	}

	// GET by ID returns session with commands
	getRec := doReq(env.handler, http.MethodGet, CanonicalRoute+"/"+created.SessionID, tok, nil, nil)
	if getRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on get, got %d", getRec.Code)
	}

	// PATCH with stale version -> 409
	stalePatch := doReq(env.handler, http.MethodPatch, CanonicalRoute+"/"+created.SessionID, tok, UpdateSessionRequest{
		Version: 99,
		Locale:  "en-US",
	}, nil)
	if stalePatch.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale version PATCH, got %d", stalePatch.Code)
	}

	// PATCH with current version -> 200 and version increments to 2
	okPatch := doReq(env.handler, http.MethodPatch, CanonicalRoute+"/"+created.SessionID, tok, UpdateSessionRequest{
		Version: 1,
		Locale:  "fr-FR",
		Status:  StatusCompleted,
	}, nil)
	if okPatch.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH, got %d body=%s", okPatch.Code, okPatch.Body.String())
	}
	var updated AudioMediaSession
	_ = json.Unmarshal(okPatch.Body.Bytes(), &updated)
	if updated.Version != 2 || updated.Locale != "fr-FR" {
		t.Fatalf("unexpected updated session: %+v", updated)
	}

	// DELETE soft-delete -> 200
	delRec := doReq(env.handler, http.MethodDelete, CanonicalRoute+"/"+created.SessionID, tok, DeleteRequest{Version: 2}, nil)
	if delRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d body=%s", delRec.Code, delRec.Body.String())
	}

	// Soft-deleted session cannot be fetched, patched, or resurrected
	if r := doReq(env.handler, http.MethodGet, CanonicalRoute+"/"+created.SessionID, tok, nil, nil); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on GET deleted session, got %d", r.Code)
	}
	if r := doReq(env.handler, http.MethodPatch, CanonicalRoute+"/"+created.SessionID, tok, UpdateSessionRequest{Version: 3, Status: StatusActive}, nil); r.Code != http.StatusGone {
		t.Fatalf("expected 410 on PATCH deleted session, got %d", r.Code)
	}
}

// Tier 3: Cross-tenant IDOR isolation, rate limit 429, OWN-09 degraded fallback, and bbolt restart persistence.
func TestTier3_IDORRateLimitDegradedFallbackAndPersistence(t *testing.T) {
	var hits atomic.Int32
	failingSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failingSrv.Close()

	// Strict rate limiter for testing 429 (burst 3)
	env := newTestEnv(t, failingSrv.URL, true, ratelimit.NewLimiter(1, 3))
	tokA := env.token(t, "tenant-a", "op-a", "operator")
	tokB := env.token(t, "tenant-b", "op-b", "operator")

	// Create session for tenant-a -> OWN-09 fails -> deterministic degraded fallback
	rec := doReq(env.handler, http.MethodPost, CanonicalRoute, tokA, CreateSessionRequest{
		Locale:    "de-DE",
		InputText: "Hallo, sichere Verbindung aktiv.",
		Codec:     CodecPCM16,
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 with degraded fallback, got %d body=%s", rec.Code, rec.Body.String())
	}
	var sess AudioMediaSession
	_ = json.Unmarshal(rec.Body.Bytes(), &sess)
	if !sess.DegradedFallbackUsed || sess.ProviderStatus != ProviderUnavailable || sess.Status != StatusDegradedFallback {
		t.Fatalf("expected degraded fallback metadata, got status=%s provider=%s degraded=%v", sess.Status, sess.ProviderStatus, sess.DegradedFallbackUsed)
	}
	if hits.Load() == 0 {
		t.Fatalf("expected OWN-09 provider server to be invoked")
	}

	// Cross-tenant IDOR isolation: tenant-b cannot GET/PATCH/DELETE tenant-a's session
	if r := doReq(env.handler, http.MethodGet, CanonicalRoute+"/"+sess.SessionID, tokB, nil, nil); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-tenant GET, got %d", r.Code)
	}
	if r := doReq(env.handler, http.MethodDelete, CanonicalRoute+"/"+sess.SessionID, tokB, nil, nil); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-tenant DELETE, got %d", r.Code)
	}

	// Rate limit 429 with Retry-After header for tenant-a after exceeding burst
	var saw429 bool
	for i := 0; i < 6; i++ {
		r := doReq(env.handler, http.MethodGet, CanonicalRoute, tokA, nil, nil)
		if r.Code == http.StatusTooManyRequests {
			if r.Header().Get("Retry-After") == "" {
				t.Fatalf("expected Retry-After header on 429")
			}
			saw429 = true
			break
		}
	}
	if !saw429 {
		t.Fatalf("expected 429 rate limit response")
	}

	// Restart persistence on bbolt: close and reopen same dbPath
	dbPath := env.dbPath
	if err := env.db.Close(); err != nil {
		t.Fatalf("close db: %v", err)
	}
	reopened, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("reopen db: %v", err)
	}
	defer reopened.Close()

	guard2, err := auth.NewGuard(reopened, env.secret)
	if err != nil {
		t.Fatalf("reopen guard: %v", err)
	}
	svc2, err := NewService(Config{
		DB:         reopened,
		Guard:      guard2,
		SigningKey: env.secret,
	})
	if err != nil {
		t.Fatalf("reopen service: %v", err)
	}

	tokA2, _ := guard2.IssueSessionToken(auth.Principal{TenantID: "tenant-a", ActorID: "op-a", Roles: []string{"viewer"}}, time.Hour)
	afterRestart := doReq(svc2.Handler(), http.MethodGet, CanonicalRoute+"/"+sess.SessionID, tokA2, nil, nil)
	if afterRestart.Code != http.StatusOK {
		t.Fatalf("expected persisted session after restart, got %d body=%s", afterRestart.Code, afterRestart.Body.String())
	}
}
