// Part of #2 (R28-F21), Refs #18
package f21edgeperf

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.etcd.io/bbolt"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
)

func openTestDB(t *testing.T, dbPath string) *bbolt.DB {
	t.Helper()
	db, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("open bbolt: %v", err)
	}
	return db
}

func newTestService(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *bbolt.DB) {
	t.Helper()
	db := openTestDB(t, dbPath)
	secret := []byte("unit-test-master-secret-f21-32bytes!!")
	svc, err := NewService(Config{
		DB:            db,
		MasterSecret:  secret,
		RateLimiter:   limiter,
		CacheCapacity: 4,
		CacheBaseTTL:  5 * time.Second,
	})
	if err != nil {
		_ = db.Close()
		t.Fatalf("NewService: %v", err)
	}
	return svc, db
}

func issueToken(t *testing.T, svc *Service, tenantID, actorID, role string) string {
	t.Helper()
	tok, err := svc.Guard().IssueSessionToken(auth.Principal{
		TenantID: tenantID,
		ActorID:  actorID,
		Roles:    []string{role},
	}, 15*time.Minute)
	if err != nil {
		t.Fatalf("IssueSessionToken: %v", err)
	}
	return tok
}

// --- Tier 1: Unit Tests ---

func TestSingleflightConcurrentCoalescing(t *testing.T) {
	sf := NewSingleflight()
	var calls atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup

	const workers = 10
	results := make([]string, workers)
	coalescedFlags := make([]bool, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			v, err, coalesced := sf.Do("tenant-a", "edge-key-1", func() (any, error) {
				calls.Add(1)
				time.Sleep(40 * time.Millisecond)
				return "shared-value", nil
			})
			if err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			results[idx] = v.(string)
			coalescedFlags[idx] = coalesced
		}(i)
	}

	close(start)
	wg.Wait()

	if got := calls.Load(); got != 1 {
		t.Fatalf("expected 1 leader execution, got %d", got)
	}
	var dups int
	for i := 0; i < workers; i++ {
		if results[i] != "shared-value" {
			t.Fatalf("worker %d got unexpected value %q", i, results[i])
		}
		if coalescedFlags[i] {
			dups++
		}
	}
	if dups != workers-1 {
		t.Fatalf("expected %d coalesced callers, got %d", workers-1, dups)
	}

	// Verify tenant isolation: same key under a different tenant must execute separately.
	v, err, coalesced := sf.Do("tenant-b", "edge-key-1", func() (any, error) {
		calls.Add(1)
		return "tenant-b-value", nil
	})
	if err != nil || coalesced || v.(string) != "tenant-b-value" {
		t.Fatalf("expected isolated execution for tenant-b, got val=%v err=%v coalesced=%v", v, err, coalesced)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("expected 2 total leader executions across tenants, got %d", got)
	}
}

func TestAdaptiveLRUCacheTTLEviction(t *testing.T) {
	now := time.Date(2026, 12, 21, 2, 0, 0, 0, time.UTC)
	cache := NewAdaptiveLRUCache(2, 10*time.Second, func() time.Time { return now })

	cache.Set("tenant-a", "k1", "v1", 10*time.Second)
	cache.Set("tenant-a", "k2", "v2", 10*time.Second)

	// Tenant isolation check.
	if _, ok := cache.Get("tenant-b", "k1"); ok {
		t.Fatal("tenant-b must not read tenant-a cache entry")
	}

	// Touch k1 so k2 becomes least recently used.
	if v, ok := cache.Get("tenant-a", "k1"); !ok || v != "v1" {
		t.Fatalf("expected hit for k1, got %v %v", v, ok)
	}

	// Insert k3; capacity=2 should evict k2.
	cache.Set("tenant-a", "k3", "v3", 10*time.Second)
	if _, ok := cache.Get("tenant-a", "k2"); ok {
		t.Fatal("expected k2 to be evicted by LRU policy")
	}

	// Advance clock past TTL; k1 and k3 must expire.
	now = now.Add(25 * time.Second)
	if evicted := cache.EvictExpired(); evicted != 2 {
		t.Fatalf("expected 2 expired entries evicted, got %d", evicted)
	}
	if stats := cache.Stats(); stats.Size != 0 || stats.Evictions < 3 {
		t.Fatalf("unexpected cache stats after TTL eviction: %+v", stats)
	}
}

func TestEvaluateBenchmarkSLAReduction(t *testing.T) {
	pct, met, err := EvaluateBenchmark(200, 120)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pct != 40.0 || !met {
		t.Fatalf("expected 40%% reduction and sla_met=true, got pct=%v met=%v", pct, met)
	}

	pct, met, err = EvaluateBenchmark(200, 121)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if met || pct >= 40.0 {
		t.Fatalf("expected sla_met=false below 40%%, got pct=%v met=%v", pct, met)
	}

	if _, _, err := EvaluateBenchmark(0, 10); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for zero baseline, got %v", err)
	}
	if _, _, err := EvaluateBenchmark(100, -1); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for negative optimized, got %v", err)
	}
}

// --- Tier 2: Integration Tests ---

func TestBBoltReopenAndPersistence(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "f21_reopen.db")
	svc, db := newTestService(t, dbPath, nil)

	created, err := svc.CreateBenchmark(context.Background(), "tenant-persist", "actor-1", CreateBenchmarkRequest{
		RunID:             "run-persist-1",
		RouteKey:          "/api/v2/vipro_vpn/sessions",
		BaselineP95Ms:     150,
		OptimizedP95Ms:    75,
		CacheHitRate:      0.92,
		CoalescedRequests: 42,
	})
	if err != nil {
		_ = db.Close()
		t.Fatalf("CreateBenchmark: %v", err)
	}
	if !created.SLAMet || created.ReductionPct != 50.0 {
		_ = db.Close()
		t.Fatalf("unexpected benchmark evaluation: %+v", created)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close db: %v", err)
	}

	svc2, db2 := newTestService(t, dbPath, nil)
	defer db2.Close()

	got, err := svc2.GetBenchmark(context.Background(), "tenant-persist", "run-persist-1")
	if err != nil {
		t.Fatalf("GetBenchmark after reopen: %v", err)
	}
	if got.RunID != created.RunID || got.Version != 1 || got.ReductionPct != 50.0 {
		t.Fatalf("persisted run mismatch: %+v", got)
	}

	events, err := svc2.ListOutboxEvents(context.Background(), "tenant-persist")
	if err != nil {
		t.Fatalf("ListOutboxEvents: %v", err)
	}
	if len(events) != 1 || events[0].Type != CloudEventType || events[0].SignatureHMAC == "" {
		t.Fatalf("expected 1 signed CloudEvent after reopen, got %+v", events)
	}
}

func TestOptimisticLockAndSoftDeleteNonResurrection(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "f21_lock.db")
	svc, db := newTestService(t, dbPath, nil)
	defer db.Close()

	ctx := context.Background()
	run, err := svc.CreateBenchmark(ctx, "tenant-lock", "actor-1", CreateBenchmarkRequest{
		RunID:          "run-lock-1",
		RouteKey:       "/edge",
		BaselineP95Ms:  100,
		OptimizedP95Ms: 50,
		CacheHitRate:   0.8,
	})
	if err != nil {
		t.Fatalf("CreateBenchmark: %v", err)
	}

	opt := 40.0
	updated, err := svc.UpdateBenchmark(ctx, "tenant-lock", "actor-1", run.RunID, UpdateBenchmarkRequest{
		OptimizedP95Ms: &opt,
		Version:        1,
	})
	if err != nil || updated.Version != 2 {
		t.Fatalf("expected version 2 on update, got %+v err=%v", updated, err)
	}

	// Stale version must fail with ErrConflict.
	if _, err := svc.UpdateBenchmark(ctx, "tenant-lock", "actor-1", run.RunID, UpdateBenchmarkRequest{
		OptimizedP95Ms: &opt,
		Version:        1,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on stale version, got %v", err)
	}

	// Soft-delete with current version.
	deleted, err := svc.DeleteBenchmark(ctx, "tenant-lock", "actor-1", run.RunID, 2)
	if err != nil || deleted.DeletedAt == nil {
		t.Fatalf("expected soft-delete success, got %+v err=%v", deleted, err)
	}

	// Update, delete, and re-create must all refuse resurrection.
	if _, err := svc.UpdateBenchmark(ctx, "tenant-lock", "actor-1", run.RunID, UpdateBenchmarkRequest{
		OptimizedP95Ms: &opt,
		Version:        deleted.Version,
	}); !errors.Is(err, ErrDeleted) {
		t.Fatalf("expected ErrDeleted on update after delete, got %v", err)
	}
	if _, err := svc.DeleteBenchmark(ctx, "tenant-lock", "actor-1", run.RunID, deleted.Version); !errors.Is(err, ErrDeleted) {
		t.Fatalf("expected ErrDeleted on duplicate delete, got %v", err)
	}
	if _, err := svc.CreateBenchmark(ctx, "tenant-lock", "actor-1", CreateBenchmarkRequest{
		RunID:          "run-lock-1",
		RouteKey:       "/edge",
		BaselineP95Ms:  100,
		OptimizedP95Ms: 50,
	}); !errors.Is(err, ErrDeleted) {
		t.Fatalf("expected ErrDeleted on recreate after delete, got %v", err)
	}
}

// --- Tier 3: HTTP Contract Tests ---

func TestHTTPContractAuthAndSpoof(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "f21_http_auth.db")
	svc, db := newTestService(t, dbPath, nil)
	defer db.Close()

	h := svc.Handler()

	// Missing auth -> 401.
	req := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/benchmarks", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", rec.Code)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", cc)
	}

	// Spoofed x-tenant-id / x-actor-id -> 401.
	tok := issueToken(t, svc, "tenant-real", "actor-real", "admin")
	reqSpoof := httptest.NewRequest(http.MethodGet, AliasRoute+"/benchmarks", nil)
	reqSpoof.Header.Set("Authorization", "Bearer "+tok)
	reqSpoof.Header.Set("x-tenant-id", "tenant-spoofed")
	reqSpoof.Header.Set("x-actor-id", "actor-spoofed")
	recSpoof := httptest.NewRecorder()
	h.ServeHTTP(recSpoof, reqSpoof)
	if recSpoof.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed identity headers, got %d", recSpoof.Code)
	}
}

func TestHTTPContractBenchmarkLifecycleAndIdempotency(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "f21_http_life.db")
	svc, db := newTestService(t, dbPath, nil)
	defer db.Close()

	h := svc.Handler()
	tokA := issueToken(t, svc, "tenant-a", "actor-a", "admin")
	tokB := issueToken(t, svc, "tenant-b", "actor-b", "admin")

	// 400 on invalid input.
	badBody := `{"route_key":"/edge","baseline_p95_ms":0,"optimized_p95_ms":10}`
	reqBad := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/benchmarks", strings.NewReader(badBody))
	reqBad.Header.Set("Authorization", "Bearer "+tokA)
	recBad := httptest.NewRecorder()
	h.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid baseline, got %d body=%s", recBad.Code, recBad.Body.String())
	}

	// 201 create with Idempotency-Key.
	createBody := `{"run_id":"run-http-1","route_key":"/edge","baseline_p95_ms":100,"optimized_p95_ms":50,"cache_hit_rate":0.95,"coalesced_requests":7}`
	reqCreate := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/benchmarks", strings.NewReader(createBody))
	reqCreate.Header.Set("Authorization", "Bearer "+tokA)
	reqCreate.Header.Set("Idempotency-Key", "idem-key-1")
	recCreate := httptest.NewRecorder()
	h.ServeHTTP(recCreate, reqCreate)
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("expected 201 on create, got %d body=%s", recCreate.Code, recCreate.Body.String())
	}

	// Idempotent replay -> same response without error.
	reqReplay := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/benchmarks", strings.NewReader(createBody))
	reqReplay.Header.Set("Authorization", "Bearer "+tokA)
	reqReplay.Header.Set("Idempotency-Key", "idem-key-1")
	recReplay := httptest.NewRecorder()
	h.ServeHTTP(recReplay, reqReplay)
	if recReplay.Code != http.StatusCreated && recReplay.Code != http.StatusOK {
		t.Fatalf("expected 201/200 on idempotent replay, got %d", recReplay.Code)
	}

	// Idempotency conflict with different payload -> 409.
	conflictBody := `{"run_id":"run-http-2","route_key":"/other","baseline_p95_ms":100,"optimized_p95_ms":50,"cache_hit_rate":0.5}`
	reqIdemConflict := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/benchmarks", strings.NewReader(conflictBody))
	reqIdemConflict.Header.Set("Authorization", "Bearer "+tokA)
	reqIdemConflict.Header.Set("Idempotency-Key", "idem-key-1")
	recIdemConflict := httptest.NewRecorder()
	h.ServeHTTP(recIdemConflict, reqIdemConflict)
	if recIdemConflict.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency conflict, got %d", recIdemConflict.Code)
	}

	// Tenant isolation: tenant-b cannot read tenant-a's benchmark.
	reqIso := httptest.NewRequest(http.MethodGet, AliasRoute+"/benchmarks/run-http-1", nil)
	reqIso.Header.Set("Authorization", "Bearer "+tokB)
	recIso := httptest.NewRecorder()
	h.ServeHTTP(recIso, reqIso)
	if recIso.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant GET, got %d", recIso.Code)
	}

	// Update with valid version -> 200.
	updBody := `{"optimized_p95_ms":40,"version":1}`
	reqUpd := httptest.NewRequest(http.MethodPatch, AliasRoute+"/benchmarks/run-http-1", strings.NewReader(updBody))
	reqUpd.Header.Set("Authorization", "Bearer "+tokA)
	recUpd := httptest.NewRecorder()
	h.ServeHTTP(recUpd, reqUpd)
	if recUpd.Code != http.StatusOK {
		t.Fatalf("expected 200 on update, got %d body=%s", recUpd.Code, recUpd.Body.String())
	}

	// Soft delete -> 200, followed by non-resurrection check -> 409.
	reqDel := httptest.NewRequest(http.MethodDelete, AliasRoute+"/benchmarks/run-http-1?version=2", nil)
	reqDel.Header.Set("Authorization", "Bearer "+tokA)
	recDel := httptest.NewRecorder()
	h.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusOK {
		t.Fatalf("expected 200 on delete, got %d body=%s", recDel.Code, recDel.Body.String())
	}

	reqResurrect := httptest.NewRequest(http.MethodPatch, AliasRoute+"/benchmarks/run-http-1", strings.NewReader(`{"optimized_p95_ms":30,"version":3}`))
	reqResurrect.Header.Set("Authorization", "Bearer "+tokA)
	recResurrect := httptest.NewRecorder()
	h.ServeHTTP(recResurrect, reqResurrect)
	if recResurrect.Code != http.StatusConflict {
		t.Fatalf("expected 409 on soft-delete resurrection attempt, got %d", recResurrect.Code)
	}
}

func TestHTTPContractRateLimit(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "f21_http_rl.db")
	limiter := ratelimit.NewLimiter(0.01, 1)
	svc, db := newTestService(t, dbPath, limiter)
	defer db.Close()

	h := svc.Handler()
	tok := issueToken(t, svc, "tenant-rl", "actor-rl", "admin")

	req1 := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/benchmarks", nil)
	req1.Header.Set("Authorization", "Bearer "+tok)
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected first request 200, got %d", rec1.Code)
	}

	req2 := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/benchmarks", nil)
	req2.Header.Set("Authorization", "Bearer "+tok)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected second request 429, got %d", rec2.Code)
	}
}

func TestHTTPContractStreamingAndCoalesce(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "f21_http_stream.db")
	svc, db := newTestService(t, dbPath, nil)
	defer db.Close()

	h := svc.Handler()
	tok := issueToken(t, svc, "tenant-stream", "actor-stream", "admin")

	// Coalesce endpoint: miss then hit.
	cBody := bytes.NewBufferString(`{"key":"route-cfg","value":"edge-v1","ttl_seconds":30}`)
	reqC1 := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/coalesce", cBody)
	reqC1.Header.Set("Authorization", "Bearer "+tok)
	recC1 := httptest.NewRecorder()
	h.ServeHTTP(recC1, reqC1)
	if recC1.Code != http.StatusOK {
		t.Fatalf("expected 200 on coalesce miss, got %d", recC1.Code)
	}
	var resp1 CoalesceResponse
	if err := json.Unmarshal(recC1.Body.Bytes(), &resp1); err != nil {
		t.Fatalf("decode coalesce resp1: %v", err)
	}
	if resp1.CacheHit || resp1.Value != "edge-v1" {
		t.Fatalf("unexpected coalesce miss response: %+v", resp1)
	}

	reqC2 := httptest.NewRequest(http.MethodPost, AliasRoute+"/coalesce", strings.NewReader(`{"key":"route-cfg"}`))
	reqC2.Header.Set("Authorization", "Bearer "+tok)
	recC2 := httptest.NewRecorder()
	h.ServeHTTP(recC2, reqC2)
	if recC2.Code != http.StatusOK {
		t.Fatalf("expected 200 on coalesce hit, got %d", recC2.Code)
	}
	var resp2 CoalesceResponse
	if err := json.Unmarshal(recC2.Body.Bytes(), &resp2); err != nil {
		t.Fatalf("decode coalesce resp2: %v", err)
	}
	if !resp2.CacheHit || resp2.Value != "edge-v1" {
		t.Fatalf("expected cache hit on second coalesce call, got %+v", resp2)
	}

	// NDJSON streaming endpoint.
	reqND := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/stream?count=3", nil)
	reqND.Header.Set("Authorization", "Bearer "+tok)
	recND := httptest.NewRecorder()
	h.ServeHTTP(recND, reqND)
	if recND.Code != http.StatusOK {
		t.Fatalf("expected 200 on NDJSON stream, got %d", recND.Code)
	}
	if ct := recND.Header().Get("Content-Type"); !strings.Contains(ct, "application/x-ndjson") {
		t.Fatalf("expected NDJSON content type, got %q", ct)
	}
	scanner := bufio.NewScanner(recND.Body)
	lines := 0
	for scanner.Scan() {
		var frame TelemetryFrame
		if err := json.Unmarshal(scanner.Bytes(), &frame); err != nil {
			t.Fatalf("invalid NDJSON frame: %v", err)
		}
		if frame.TenantID != "tenant-stream" || !frame.SLAMet {
			t.Fatalf("unexpected telemetry frame: %+v", frame)
		}
		lines++
	}
	if lines != 3 {
		t.Fatalf("expected 3 NDJSON frames, got %d", lines)
	}

	// SSE streaming endpoint.
	reqSSE := httptest.NewRequest(http.MethodGet, AliasRoute+"/stream?count=2&format=sse", nil)
	reqSSE.Header.Set("Authorization", "Bearer "+tok)
	recSSE := httptest.NewRecorder()
	h.ServeHTTP(recSSE, reqSSE)
	if recSSE.Code != http.StatusOK {
		t.Fatalf("expected 200 on SSE stream, got %d", recSSE.Code)
	}
	if ct := recSSE.Header().Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		t.Fatalf("expected SSE content type, got %q", ct)
	}
	if got := strings.Count(recSSE.Body.String(), "event: telemetry"); got != 2 {
		t.Fatalf("expected 2 SSE telemetry events, got %d", got)
	}
}
