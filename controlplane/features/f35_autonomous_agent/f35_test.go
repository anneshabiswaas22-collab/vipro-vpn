package f35_autonomous_agent

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.etcd.io/bbolt"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
)

const (
	testAuthSecret    = "0123456789abcdef0123456789abcdef"
	testSigningSecret = "fedcba9876543210fedcba9876543210"
)

type testEnv struct {
	db      *bbolt.DB
	guard   *auth.Guard
	svc     *Service
	handler http.Handler
}

func newTestEnv(t *testing.T, cfg Config) *testEnv {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "f35.db")
	db, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("open bbolt: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	return newTestEnvWithDB(t, db, cfg)
}

func newTestEnvWithDB(t *testing.T, db *bbolt.DB, cfg Config) *testEnv {
	t.Helper()
	if len(cfg.SigningKey) == 0 {
		cfg.SigningKey = []byte(testSigningSecret)
	}
	guard, err := auth.NewGuard(db, []byte(testAuthSecret))
	if err != nil {
		t.Fatalf("new auth guard: %v", err)
	}
	svc, err := NewService(db, cfg)
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	mux := http.NewServeMux()
	svc.RegisterRoutes(mux, guard)
	return &testEnv{
		db:      db,
		guard:   guard,
		svc:     svc,
		handler: mux,
	}
}

func issueToken(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{
		TenantID: tenantID,
		ActorID:  actorID,
		Roles:    roles,
	}, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doReq(t *testing.T, h http.Handler, method, target, token string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(data)
	}
	req := httptest.NewRequest(method, target, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAuthFailClosedAndSpoofedHeaders(t *testing.T) {
	env := newTestEnv(t, Config{})

	// Missing token -> 401
	rec := doReq(t, env.handler, http.MethodGet, CanonicalRoute, "", nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing token, got %d", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", got)
	}

	// Viewer cannot POST -> 403
	viewerTok := issueToken(t, env.guard, "tenant-a", "viewer-1", "viewer")
	rec = doReq(t, env.handler, http.MethodPost, CanonicalRoute, viewerTok, CreateRunRequest{
		Goal:         "inspect mesh latency",
		MaxSteps:     5,
		AllowedTools: []string{"latency.probe"},
	}, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rec.Code)
	}

	// Valid Bearer token with spoofed X-Tenant-Id / X-Actor-Id -> 401 fail-closed
	opTok := issueToken(t, env.guard, "tenant-a", "actor-1", "operator")
	for _, hdr := range []map[string]string{
		{"X-Tenant-Id": "tenant-b"},
		{"X-Actor-Id": "evil-actor"},
	} {
		rec = doReq(t, env.handler, http.MethodGet, CanonicalRoute, opTok, nil, hdr)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for spoofed header %v, got %d", hdr, rec.Code)
		}
	}
}

func TestCRUDValidationIdempotencyOptimisticLockAndSoftDelete(t *testing.T) {
	env := newTestEnv(t, Config{})
	tok := issueToken(t, env.guard, "tenant-a", "actor-1", "operator")

	// max_steps out of bounds -> 400
	for _, badSteps := range []int{0, -1, 26, 100} {
		rec := doReq(t, env.handler, http.MethodPost, CanonicalRoute, tok, CreateRunRequest{
			Goal:         "bounded test",
			MaxSteps:     badSteps,
			AllowedTools: []string{"route.score"},
		}, nil)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for max_steps=%d, got %d", badSteps, rec.Code)
		}
	}

	// Unknown tool in allowlist -> 400
	rec := doReq(t, env.handler, http.MethodPost, CanonicalRoute, tok, CreateRunRequest{
		Goal:         "bad tool test",
		MaxSteps:     3,
		AllowedTools: []string{"shell.exec"},
	}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unauthorized allowlist tool, got %d", rec.Code)
	}

	// Requested tool outside allowed_tools -> 400
	rec = doReq(t, env.handler, http.MethodPost, CanonicalRoute, tok, CreateRunRequest{
		Goal:           "mismatch tool test",
		MaxSteps:       3,
		AllowedTools:   []string{"route.score"},
		RequestedTools: []string{"topology.inspect"},
	}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for requested tool outside allowlist, got %d", rec.Code)
	}

	// Create via alias route with Idempotency-Key
	createReq := CreateRunRequest{
		Goal:         "optimize egress routing",
		MaxSteps:     2,
		AllowedTools: []string{"route.score", "latency.probe"},
	}
	rec1 := doReq(t, env.handler, http.MethodPost, AliasRoute, tok, createReq, map[string]string{
		"Idempotency-Key": "idem-f35-001",
	})
	if rec1.Code != http.StatusCreated {
		t.Fatalf("expected 201 on create, got %d: %s", rec1.Code, rec1.Body.String())
	}

	var created AgentRun
	if err := json.Unmarshal(rec1.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created run: %v", err)
	}
	if created.CloudEventType != CloudEventType {
		t.Fatalf("unexpected cloudevent type: %q", created.CloudEventType)
	}
	if !env.svc.VerifyRunReceipt(&created) {
		t.Fatalf("expected valid HMAC receipt signature")
	}
	if !created.DegradedFallbackUsed || created.FallbackCode != FallbackCodeUnavailable {
		t.Fatalf("expected degraded fallback when no provider endpoint is set, got %+v", created)
	}

	// Idempotency replay with identical payload -> 201 + same id
	rec2 := doReq(t, env.handler, http.MethodPost, AliasRoute, tok, createReq, map[string]string{
		"Idempotency-Key": "idem-f35-001",
	})
	if rec2.Code != http.StatusCreated {
		t.Fatalf("expected 201 on idempotency replay, got %d", rec2.Code)
	}
	var replayed AgentRun
	if err := json.Unmarshal(rec2.Body.Bytes(), &replayed); err != nil {
		t.Fatalf("unmarshal replayed run: %v", err)
	}
	if replayed.ID != created.ID {
		t.Fatalf("expected replayed ID %s, got %s", created.ID, replayed.ID)
	}

	// Idempotency key reused with mismatched payload -> 409
	mismatchReq := createReq
	mismatchReq.Goal = "different goal"
	rec3 := doReq(t, env.handler, http.MethodPost, AliasRoute, tok, mismatchReq, map[string]string{
		"Idempotency-Key": "idem-f35-001",
	})
	if rec3.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency payload mismatch, got %d", rec3.Code)
	}

	// PATCH with unauthorized tool -> 400
	rec = doReq(t, env.handler, http.MethodPatch, CanonicalRoute+"/"+created.ID, tok, PatchRunRequest{
		Version: 1,
		Checkpoint: &CheckpointInput{
			Phase:         "ACT",
			ToolName:      "topology.inspect",
			Input:         "probe",
			OutputSummary: "should fail",
		},
	}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for disallowed tool on PATCH, got %d", rec.Code)
	}

	// PATCH step 1 valid
	rec = doReq(t, env.handler, http.MethodPatch, CanonicalRoute+"/"+created.ID, tok, PatchRunRequest{
		Version:   1,
		NextState: StateRunning,
		Checkpoint: &CheckpointInput{
			Phase:         "ACT",
			ToolName:      "latency.probe",
			Input:         "region=ap-south-1",
			OutputSummary: "rtt=18ms",
		},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH step 1, got %d: %s", rec.Code, rec.Body.String())
	}
	var afterStep1 AgentRun
	if err := json.Unmarshal(rec.Body.Bytes(), &afterStep1); err != nil {
		t.Fatalf("unmarshal step 1 run: %v", err)
	}
	if afterStep1.Version != 2 || afterStep1.StepCount != 1 || afterStep1.TraceDigest == created.TraceDigest {
		t.Fatalf("unexpected run state after step 1: %+v", afterStep1)
	}

	// Stale optimistic lock version -> 409
	rec = doReq(t, env.handler, http.MethodPatch, CanonicalRoute+"/"+created.ID, tok, PatchRunRequest{
		Version:   1,
		NextState: StateCompleted,
	}, nil)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale version, got %d", rec.Code)
	}

	// GET list and GET by ID
	rec = doReq(t, env.handler, http.MethodGet, CanonicalRoute, tok, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on list, got %d", rec.Code)
	}
	var list ListRunsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || list.Count != 1 {
		t.Fatalf("expected 1 run in list, got %+v err=%v", list, err)
	}

	// Soft DELETE -> 204
	rec = doReq(t, env.handler, http.MethodDelete, CanonicalRoute+"/"+created.ID, tok, nil, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on soft delete, got %d", rec.Code)
	}

	// Non-resurrection: GET/PATCH/DELETE on soft-deleted run -> 404
	rec = doReq(t, env.handler, http.MethodGet, CanonicalRoute+"/"+created.ID, tok, nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on GET soft-deleted run, got %d", rec.Code)
	}
	rec = doReq(t, env.handler, http.MethodPatch, CanonicalRoute+"/"+created.ID, tok, PatchRunRequest{
		Version:   afterStep1.Version + 1,
		NextState: StateRunning,
	}, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on PATCH soft-deleted run, got %d", rec.Code)
	}
	rec = doReq(t, env.handler, http.MethodDelete, CanonicalRoute+"/"+created.ID, tok, nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on repeat DELETE, got %d", rec.Code)
	}
}

func TestCrossTenantIDORRateLimitFallbackAndPersistence(t *testing.T) {
	// Unavailable local test server to exercise resilienthttp + degraded fallback
	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer deadSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "persist.db")
	db, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("open bbolt: %v", err)
	}

	env := newTestEnvWithDB(t, db, Config{
		ProviderEndpoint:     deadSrv.URL,
		AllowLoopbackForTest: true,
		Limiter:              ratelimit.NewLimiter(100, 100),
	})

	tokA := issueToken(t, env.guard, "tenant-a", "actor-a", "operator")
	tokB := issueToken(t, env.guard, "tenant-b", "actor-b", "operator")

	rec := doReq(t, env.handler, http.MethodPost, CanonicalRoute, tokA, CreateRunRequest{
		Goal:         "diagnose tunnel jitter",
		MaxSteps:     4,
		AllowedTools: []string{"tunnel.health"},
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var runA AgentRun
	if err := json.Unmarshal(rec.Body.Bytes(), &runA); err != nil {
		t.Fatalf("unmarshal runA: %v", err)
	}
	if !runA.DegradedFallbackUsed || runA.FallbackCode != FallbackCodeUnavailable {
		t.Fatalf("expected degraded fallback on 503 provider, got %+v", runA)
	}
	if !strings.Contains(runA.PlanSummary, "heuristic-plan") {
		t.Fatalf("expected heuristic plan summary, got %q", runA.PlanSummary)
	}

	// Cross-tenant IDOR: tenant B cannot GET/PATCH/DELETE tenant A's run
	if r := doReq(t, env.handler, http.MethodGet, CanonicalRoute+"/"+runA.ID, tokB, nil, nil); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-tenant GET, got %d", r.Code)
	}
	if r := doReq(t, env.handler, http.MethodPatch, CanonicalRoute+"/"+runA.ID, tokB, PatchRunRequest{
		Version:   1,
		NextState: StateRunning,
	}, nil); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-tenant PATCH, got %d", r.Code)
	}
	if r := doReq(t, env.handler, http.MethodDelete, CanonicalRoute+"/"+runA.ID, tokB, nil, nil); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-tenant DELETE, got %d", r.Code)
	}

	// Re-open bbolt db to verify persistence across restarts
	if err := db.Close(); err != nil {
		t.Fatalf("close bbolt: %v", err)
	}
	db2, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("reopen bbolt: %v", err)
	}
	defer func() { _ = db2.Close() }()

	env2 := newTestEnvWithDB(t, db2, Config{
		Limiter: ratelimit.NewLimiter(0.01, 1), // strict limiter for 429 check
	})
	tokA2 := issueToken(t, env2.guard, "tenant-a", "actor-a", "operator")

	// First request succeeds and verifies persisted run
	r1 := doReq(t, env2.handler, http.MethodGet, CanonicalRoute+"/"+runA.ID, tokA2, nil, nil)
	if r1.Code != http.StatusOK {
		t.Fatalf("expected persisted run 200 after reopen, got %d", r1.Code)
	}
	// Second immediate request hits strict rate limiter -> 429
	r2 := doReq(t, env2.handler, http.MethodGet, CanonicalRoute+"/"+runA.ID, tokA2, nil, nil)
	if r2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on rate limit breach, got %d", r2.Code)
	}
}
