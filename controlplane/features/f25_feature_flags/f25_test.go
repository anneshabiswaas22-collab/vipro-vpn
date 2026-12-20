// Part of #2 (R28-F25), Refs #18
package f25flags

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"go.etcd.io/bbolt"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/resilienthttp"
)

type testEnv struct {
	dbPath  string
	db      *bbolt.DB
	guard   *auth.Guard
	idem    *idempotency.Store
	limiter *ratelimit.Limiter
	svc     *Service
	mux     *http.ServeMux
	secret  []byte
}

func newTestEnv(t *testing.T, rate float64, burst int, own14URL string) *testEnv {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "f25.db")
	secret := []byte("f25-test-master-secret-key-32bytes!")
	env := openTestEnv(t, dbPath, secret, rate, burst, own14URL)
	t.Cleanup(func() {
		if env.db != nil {
			_ = env.db.Close()
		}
	})
	return env
}

func openTestEnv(t *testing.T, dbPath string, secret []byte, rate float64, burst int, own14URL string) *testEnv {
	t.Helper()
	db, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("open bbolt: %v", err)
	}
	guard, err := auth.NewGuard(db, secret)
	if err != nil {
		_ = db.Close()
		t.Fatalf("auth.NewGuard: %v", err)
	}
	idem, err := idempotency.NewStore(db)
	if err != nil {
		_ = db.Close()
		t.Fatalf("idempotency.NewStore: %v", err)
	}
	limiter := ratelimit.NewLimiter(rate, burst)
	own14Client := resilienthttp.NewClient(resilienthttp.Config{
		ProviderCode:   ProviderUnavailable,
		RequestTimeout: 500 * time.Millisecond,
	})
	svc, err := NewService(Config{
		DB:               db,
		Guard:            guard,
		IdempotencyStore: idem,
		Limiter:          limiter,
		MasterKey:        secret,
		OWN14Client:      own14Client,
		OWN14SyncURL:     own14URL,
	})
	if err != nil {
		_ = db.Close()
		t.Fatalf("NewService: %v", err)
	}
	mux := http.NewServeMux()
	svc.RegisterRoutes(mux)
	return &testEnv{
		dbPath:  dbPath,
		db:      db,
		guard:   guard,
		idem:    idem,
		limiter: limiter,
		svc:     svc,
		mux:     mux,
		secret:  secret,
	}
}

func (e *testEnv) token(t *testing.T, tenantID, actorID string) string {
	t.Helper()
	tok, err := e.guard.IssueSessionToken(auth.Principal{
		TenantID: tenantID,
		ActorID:  actorID,
		Roles:    []string{"operator"},
	}, time.Hour)
	if err != nil {
		t.Fatalf("IssueSessionToken: %v", err)
	}
	return tok
}

// Tier 1: Unit tests — sticky bucketing determinism and <2ms local SLA.
func TestBucketBasisPointsDeterminismAndRange(t *testing.T) {
	first := BucketBasisPoints("salt-alpha", "tenant-1", "device-42")
	if first < 0 || first >= 10000 {
		t.Fatalf("bucket out of range [0,9999]: %d", first)
	}
	for i := 0; i < 100; i++ {
		if got := BucketBasisPoints("salt-alpha", "tenant-1", "device-42"); got != first {
			t.Fatalf("non-deterministic bucket on iter %d: got %d want %d", i, got, first)
		}
	}
	// Verify sensitivity to salt and tenant boundaries.
	otherSalt := BucketBasisPoints("salt-beta", "tenant-1", "device-42")
	otherTenant := BucketBasisPoints("salt-alpha", "tenant-2", "device-42")
	if otherSalt == first && otherTenant == first {
		t.Fatalf("expected salt/tenant change to alter hash bucket")
	}
}

func TestLocalEvaluationSLAUnder2ms(t *testing.T) {
	env := newTestEnv(t, 1000, 1000, "")
	_, created, err := env.svc.UpsertFlag("tenant-sla", UpsertFlagRequest{
		FlagKey:    "wireguard_turbo",
		Enabled:    true,
		RolloutPct: 50,
		Variants: []Variant{
			{Key: "control", Weight: 50},
			{Key: "treatment", Weight: 50},
		},
		Salt: "sla-salt",
	})
	if err != nil || !created {
		t.Fatalf("seed flag failed: created=%v err=%v", created, err)
	}
	start := time.Now()
	resp, err := env.svc.Evaluate("tenant-sla", EvaluateRequest{
		FlagKey:    "wireguard_turbo",
		SubjectKey: "subject-123",
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	if elapsed >= 2*time.Millisecond {
		t.Fatalf("local evaluation exceeded 2ms SLA: %v", elapsed)
	}
	if resp.CloudEventType != CloudEventType {
		t.Fatalf("unexpected CloudEventType: got %q want %q", resp.CloudEventType, CloudEventType)
	}
	if resp.Signature == "" {
		t.Fatalf("expected non-empty HMAC signature on exposure")
	}
}

// Tier 2: Integration tests — bbolt reopen, optimistic locking, soft-delete non-resurrection, OWN14 fallback.
func TestBboltReopenOptimisticLockSoftDeleteAndOWN14Fallback(t *testing.T) {
	// Mock OWN-14 returning 503 to trigger graceful degraded mode.
	own14 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer own14.Close()

	env := newTestEnv(t, 100, 100, own14.URL)
	flag, created, err := env.svc.UpsertFlag("tenant-int", UpsertFlagRequest{
		FlagKey:    "kill_switch_v2",
		Enabled:    true,
		RolloutPct: 100,
		Variants:   []Variant{{Key: "on", Weight: 100}},
		Salt:       "int-salt",
	})
	if err != nil || !created || flag.Version != 1 {
		t.Fatalf("create failed: flag=%+v created=%v err=%v", flag, created, err)
	}

	// Optimistic lock mismatch must return ErrVersionConflict.
	_, _, err = env.svc.UpsertFlag("tenant-int", UpsertFlagRequest{
		FlagKey:    "kill_switch_v2",
		Enabled:    false,
		RolloutPct: 0,
		Version:    99,
	})
	if !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("expected ErrVersionConflict, got %v", err)
	}

	// Record an exposure so OWN-14 sync has pending data.
	if _, err := env.svc.Evaluate("tenant-int", EvaluateRequest{
		FlagKey:    "kill_switch_v2",
		SubjectKey: "node-1",
	}); err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}

	// Close and reopen bbolt to prove ACID persistence without in-memory maps.
	dbPath := env.dbPath
	secret := env.secret
	if err := env.db.Close(); err != nil {
		t.Fatalf("close db: %v", err)
	}
	reopened := openTestEnv(t, dbPath, secret, 100, 100, own14.URL)
	defer func() { _ = reopened.db.Close() }()

	flags, err := reopened.svc.ListFlags("tenant-int")
	if err != nil || len(flags) != 1 || flags[0].FlagKey != "kill_switch_v2" {
		t.Fatalf("reopen ListFlags mismatch: flags=%+v err=%v", flags, err)
	}

	// OWN-14 sync should degrade gracefully with OWN14_PROVIDER_UNAVAILABLE and retain pending exposures.
	syncRes, err := reopened.svc.SyncExposures(context.Background(), "tenant-int")
	if err != nil {
		t.Fatalf("SyncExposures returned error: %v", err)
	}
	if !syncRes.Degraded || syncRes.ProviderCode != ProviderUnavailable || syncRes.PendingCount != 1 {
		t.Fatalf("expected degraded OWN14 fallback with 1 pending, got %+v", syncRes)
	}

	// Soft-delete flag and verify non-resurrection.
	if _, err := reopened.svc.SoftDeleteFlag("tenant-int", "kill_switch_v2", 1); err != nil {
		t.Fatalf("SoftDeleteFlag failed: %v", err)
	}
	_, _, err = reopened.svc.UpsertFlag("tenant-int", UpsertFlagRequest{
		FlagKey:    "kill_switch_v2",
		Enabled:    true,
		RolloutPct: 100,
		Version:    2,
	})
	if !errors.Is(err, ErrDeleted) {
		t.Fatalf("expected ErrDeleted on resurrection attempt, got %v", err)
	}
}

// Tier 3: HTTP contract tests — 401/401-spoof/400/409-idem/429/201/200, tenant isolation, Cache-Control: no-store.
func TestHTTPContractsAndTenantIsolation(t *testing.T) {
	env := newTestEnv(t, 100, 100, "")
	tokA := env.token(t, "tenant-a", "actor-a")
	tokB := env.token(t, "tenant-b", "actor-b")

	// 401 missing auth.
	req := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/flags", nil)
	rec := httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing auth: got %d want 401", rec.Code)
	}

	// 401 spoofed x-tenant-id / x-actor-* headers.
	req = httptest.NewRequest(http.MethodGet, AliasRoute+"/flags", nil)
	req.Header.Set("Authorization", "Bearer "+tokA)
	req.Header.Set("X-Tenant-Id", "tenant-b")
	rec = httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("spoofed header: got %d want 401", rec.Code)
	}

	// 400 invalid payload (rollout_pct > 100).
	badBody, _ := json.Marshal(UpsertFlagRequest{FlagKey: "bad_flag", Enabled: true, RolloutPct: 150})
	req = httptest.NewRequest(http.MethodPost, CanonicalRoute+"/flags", bytes.NewReader(badBody))
	req.Header.Set("Authorization", "Bearer "+tokA)
	rec = httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid payload: got %d want 400", rec.Code)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", rec.Header().Get("Cache-Control"))
	}

	// 201 create with Idempotency-Key.
	createBody, _ := json.Marshal(UpsertFlagRequest{
		FlagKey:    "split_tunnel_v2",
		Enabled:    true,
		RolloutPct: 80,
		Variants:   []Variant{{Key: "on", Weight: 100}},
	})
	req = httptest.NewRequest(http.MethodPost, CanonicalRoute+"/flags", bytes.NewReader(createBody))
	req.Header.Set("Authorization", "Bearer "+tokA)
	req.Header.Set("Idempotency-Key", "idem-001")
	rec = httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create flag: got %d want 201, body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on 201")
	}

	// 409 idempotency conflict (same key, different body).
	diffBody, _ := json.Marshal(UpsertFlagRequest{FlagKey: "split_tunnel_v2", Enabled: false, RolloutPct: 10})
	req = httptest.NewRequest(http.MethodPost, CanonicalRoute+"/flags", bytes.NewReader(diffBody))
	req.Header.Set("Authorization", "Bearer "+tokA)
	req.Header.Set("Idempotency-Key", "idem-001")
	rec = httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("idempotency conflict: got %d want 409", rec.Code)
	}

	// Tenant isolation: tenant-b must see 0 flags.
	req = httptest.NewRequest(http.MethodGet, AliasRoute+"/flags", nil)
	req.Header.Set("Authorization", "Bearer "+tokB)
	rec = httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("tenant-b list: got %d want 200", rec.Code)
	}
	var listResp struct {
		Flags []FlagAssignment `json:"flags"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode tenant-b list: %v", err)
	}
	if len(listResp.Flags) != 0 {
		t.Fatalf("tenant isolation violated: tenant-b saw %d flags", len(listResp.Flags))
	}

	// 200 evaluate for tenant-a.
	evalBody, _ := json.Marshal(EvaluateRequest{FlagKey: "split_tunnel_v2", SubjectKey: "user-7"})
	req = httptest.NewRequest(http.MethodPost, CanonicalRoute+"/evaluate", bytes.NewReader(evalBody))
	req.Header.Set("Authorization", "Bearer "+tokA)
	rec = httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("evaluate: got %d want 200", rec.Code)
	}

	// 200 sync degraded (no OWN-14 URL configured).
	req = httptest.NewRequest(http.MethodPost, CanonicalRoute+"/sync", nil)
	req.Header.Set("Authorization", "Bearer "+tokA)
	rec = httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("sync: got %d want 200", rec.Code)
	}

	// 200 soft delete.
	req = httptest.NewRequest(http.MethodDelete, CanonicalRoute+"/flags/split_tunnel_v2?version=1", nil)
	req.Header.Set("Authorization", "Bearer "+tokA)
	rec = httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete: got %d want 200, body=%s", rec.Code, rec.Body.String())
	}
}

func TestHTTPRateLimit429(t *testing.T) {
	env := newTestEnv(t, 0.001, 1, "")
	tok := env.token(t, "tenant-rl", "actor-rl")

	req := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/flags", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("first request: got %d want 200", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, CanonicalRoute+"/flags", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second request: got %d want 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429")
	}
}
