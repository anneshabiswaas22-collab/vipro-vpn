// Package f21edgeperf implements R28-F21: Edge Caching, Streaming & Latency Optimization.
// Part of #2 (R28-F21), Refs #18
package f21edgeperf

import (
	"bytes"
	"container/list"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.etcd.io/bbolt"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	vcrypto "github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
)

const (
	// CanonicalRoute is the primary HTTP route prefix for R28-F21.
	CanonicalRoute = "/api/v2/vipro_vpn/edge-caching-streaming-latency-optimization"
	// AliasRoute is the short HTTP alias route prefix for R28-F21.
	AliasRoute = "/api/v2/vipro_vpn/edge-perf"
	// CloudEventType is the signed CloudEvents v1 type for benchmark mutations.
	CloudEventType = "com.aether.r28.edge_caching_streaming_latency_optimization.v1"
	// CloudEventSource identifies this control plane feature in emitted events.
	CloudEventSource = "vipro-vpn/controlplane/f21-edge-perf"
	// DefaultSLAReductionPct is the minimum required P95 latency reduction vs baseline.
	DefaultSLAReductionPct = 40.0

	maxRequestBodyBytes = 1 << 20 // 1 MiB
)

var (
	bucketBenchmarks = []byte("f21_perf_benchmark_runs")
	bucketOutbox     = []byte("f21_cloudevents_outbox")

	// ErrNotFound indicates a benchmark run was not found for the tenant.
	ErrNotFound = errors.New("f21: benchmark run not found")
	// ErrConflict indicates an optimistic locking version mismatch.
	ErrConflict = errors.New("f21: version conflict")
	// ErrDeleted indicates an attempt to modify or resurrect a soft-deleted run.
	ErrDeleted = errors.New("f21: benchmark run is deleted and cannot be resurrected")
	// ErrInvalidInput indicates request validation failure.
	ErrInvalidInput = errors.New("f21: invalid input")
)

// BenchmarkRun represents a persisted P95 latency benchmark record.
type BenchmarkRun struct {
	RunID             string     `json:"run_id"`
	TenantID          string     `json:"tenant_id"`
	RouteKey          string     `json:"route_key"`
	BaselineP95Ms     float64    `json:"baseline_p95_ms"`
	OptimizedP95Ms    float64    `json:"optimized_p95_ms"`
	ReductionPct      float64    `json:"reduction_pct"`
	SLAMet            bool       `json:"sla_met"`
	CacheHitRate      float64    `json:"cache_hit_rate"`
	CoalescedRequests int64      `json:"coalesced_requests"`
	Version           int64      `json:"version"`
	DeletedAt         *time.Time `json:"deleted_at,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

// CreateBenchmarkRequest is the payload for creating a benchmark run.
type CreateBenchmarkRequest struct {
	RunID             string  `json:"run_id,omitempty"`
	RouteKey          string  `json:"route_key"`
	BaselineP95Ms     float64 `json:"baseline_p95_ms"`
	OptimizedP95Ms    float64 `json:"optimized_p95_ms"`
	CacheHitRate      float64 `json:"cache_hit_rate"`
	CoalescedRequests int64   `json:"coalesced_requests"`
}

// UpdateBenchmarkRequest is the payload for updating a benchmark run with optimistic locking.
type UpdateBenchmarkRequest struct {
	RouteKey          *string  `json:"route_key,omitempty"`
	BaselineP95Ms     *float64 `json:"baseline_p95_ms,omitempty"`
	OptimizedP95Ms    *float64 `json:"optimized_p95_ms,omitempty"`
	CacheHitRate      *float64 `json:"cache_hit_rate,omitempty"`
	CoalescedRequests *int64   `json:"coalesced_requests,omitempty"`
	Version           int64    `json:"version"`
}

// CoalesceRequest is the payload for the /coalesce endpoint.
type CoalesceRequest struct {
	Key        string `json:"key"`
	Value      string `json:"value,omitempty"`
	TTLSeconds int    `json:"ttl_seconds,omitempty"`
	ForceMiss  bool   `json:"force_miss,omitempty"`
}

// CoalesceResponse is returned by the /coalesce endpoint.
type CoalesceResponse struct {
	TenantID          string  `json:"tenant_id"`
	Key               string  `json:"key"`
	Value             string  `json:"value"`
	CacheHit          bool    `json:"cache_hit"`
	Coalesced         bool    `json:"coalesced"`
	CacheHitRate      float64 `json:"cache_hit_rate"`
	CoalescedRequests int64   `json:"coalesced_requests"`
	CacheSize         int     `json:"cache_size"`
	Evictions         int64   `json:"evictions"`
}

// TelemetryFrame is emitted incrementally on the /stream endpoint.
type TelemetryFrame struct {
	Sequence          int       `json:"sequence"`
	TenantID          string    `json:"tenant_id"`
	RouteKey          string    `json:"route_key"`
	BaselineP95Ms     float64   `json:"baseline_p95_ms"`
	OptimizedP95Ms    float64   `json:"optimized_p95_ms"`
	ReductionPct      float64   `json:"reduction_pct"`
	SLAMet            bool      `json:"sla_met"`
	CacheHitRate      float64   `json:"cache_hit_rate"`
	CoalescedRequests int64     `json:"coalesced_requests"`
	Timestamp         time.Time `json:"timestamp"`
}

// OutboxEvent stores a signed CloudEvents v1 record in bbolt.
type OutboxEvent struct {
	ID              string          `json:"id"`
	SpecVersion     string          `json:"specversion"`
	Type            string          `json:"type"`
	Source          string          `json:"source"`
	Subject         string          `json:"subject"`
	TenantID        string          `json:"tenant_id"`
	ActorID         string          `json:"actor_id"`
	Action          string          `json:"action"`
	Time            time.Time       `json:"time"`
	DataContentType string          `json:"datacontenttype"`
	Data            json.RawMessage `json:"data"`
	DigestSHA256    string          `json:"digest_sha256"`
	SignatureHMAC   string          `json:"signature_hmac"`
}

// EvaluateBenchmark computes latency reduction percentage and verifies whether
// optimizedP95Ms meets the >= 40% reduction SLA against baselineP95Ms.
func EvaluateBenchmark(baselineP95Ms, optimizedP95Ms float64) (reductionPct float64, slaMet bool, err error) {
	if baselineP95Ms <= 0 {
		return 0, false, fmt.Errorf("%w: baseline_p95_ms must be > 0", ErrInvalidInput)
	}
	if optimizedP95Ms < 0 {
		return 0, false, fmt.Errorf("%w: optimized_p95_ms must be >= 0", ErrInvalidInput)
	}
	reductionPct = ((baselineP95Ms - optimizedP95Ms) / baselineP95Ms) * 100.0
	slaMet = reductionPct >= DefaultSLAReductionPct
	return reductionPct, slaMet, nil
}

// SingleflightStats captures request coalescer metrics.
type SingleflightStats struct {
	TotalCalls        int64
	LeaderExecutions  int64
	CoalescedRequests int64
	InFlight          int
}

type flightCall struct {
	wg   sync.WaitGroup
	val  any
	err  error
	dups int64
}

// Singleflight deduplicates concurrent identical tenant+key lookups using sync.Mutex and sync.WaitGroup.
type Singleflight struct {
	mu                sync.Mutex
	calls             map[string]*flightCall
	totalCalls        int64
	leaderExecutions  int64
	coalescedRequests int64
}

// NewSingleflight constructs a new Singleflight request coalescer.
func NewSingleflight() *Singleflight {
	return &Singleflight{
		calls: make(map[string]*flightCall),
	}
}

// Do executes fn at most once for concurrent calls sharing the same (tenantID, key).
// It returns (value, err, coalesced) where coalesced is true when the caller reused an in-flight call.
func (s *Singleflight) Do(tenantID, key string, fn func() (any, error)) (any, error, bool) {
	scopedKey := tenantID + "\x00" + key

	s.mu.Lock()
	s.totalCalls++
	if c, ok := s.calls[scopedKey]; ok {
		c.dups++
		s.coalescedRequests++
		s.mu.Unlock()
		c.wg.Wait()
		return c.val, c.err, true
	}

	c := &flightCall{}
	c.wg.Add(1)
	s.calls[scopedKey] = c
	s.leaderExecutions++
	s.mu.Unlock()

	func() {
		defer func() {
			s.mu.Lock()
			delete(s.calls, scopedKey)
			s.mu.Unlock()
			c.wg.Done()
		}()
		c.val, c.err = fn()
	}()

	return c.val, c.err, false
}

// Stats returns a snapshot of coalescer counters.
func (s *Singleflight) Stats() SingleflightStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return SingleflightStats{
		TotalCalls:        s.totalCalls,
		LeaderExecutions:  s.leaderExecutions,
		CoalescedRequests: s.coalescedRequests,
		InFlight:          len(s.calls),
	}
}

// CacheStats captures tenant-scoped adaptive LRU cache metrics.
type CacheStats struct {
	Size      int
	Hits      int64
	Misses    int64
	Evictions int64
	HitRate   float64
}

type cacheEntry struct {
	scopedKey string
	tenantID  string
	key       string
	value     any
	expiresAt time.Time
	hits      int64
}

// AdaptiveLRUCache is a thread-safe, tenant-scoped LRU cache with TTL eviction
// and adaptive TTL scaling based on access frequency.
type AdaptiveLRUCache struct {
	mu        sync.Mutex
	capacity  int
	baseTTL   time.Duration
	minTTL    time.Duration
	maxTTL    time.Duration
	clock     func() time.Time
	items     map[string]*list.Element
	order     *list.List
	hits      int64
	misses    int64
	evictions int64
}

// NewAdaptiveLRUCache constructs a bounded tenant-scoped adaptive LRU cache.
func NewAdaptiveLRUCache(capacity int, baseTTL time.Duration, clock func() time.Time) *AdaptiveLRUCache {
	if capacity <= 0 {
		capacity = 256
	}
	if baseTTL <= 0 {
		baseTTL = 30 * time.Second
	}
	if clock == nil {
		clock = time.Now
	}
	return &AdaptiveLRUCache{
		capacity: capacity,
		baseTTL:  baseTTL,
		minTTL:   baseTTL / 2,
		maxTTL:   baseTTL * 4,
		clock:    clock,
		items:    make(map[string]*list.Element, capacity),
		order:    list.New(),
	}
}

func (c *AdaptiveLRUCache) adaptiveTTL(base time.Duration, hits int64) time.Duration {
	if base <= 0 {
		base = c.baseTTL
	}
	switch {
	case hits >= 4:
		d := base * 2
		if d > c.maxTTL {
			return c.maxTTL
		}
		return d
	case hits == 0:
		d := base
		if d < c.minTTL && c.minTTL > 0 {
			return c.minTTL
		}
		return d
	default:
		return base
	}
}

// Get retrieves a value scoped to tenantID. Expired entries are evicted on access.
func (c *AdaptiveLRUCache) Get(tenantID, key string) (any, bool) {
	scopedKey := tenantID + "\x00" + key
	now := c.clock()

	c.mu.Lock()
	defer c.mu.Unlock()

	elem, ok := c.items[scopedKey]
	if !ok {
		c.misses++
		return nil, false
	}

	entry := elem.Value.(*cacheEntry)
	if !now.Before(entry.expiresAt) {
		c.removeElement(elem)
		c.evictions++
		c.misses++
		return nil, false
	}

	entry.hits++
	// Adaptively extend TTL for hot entries up to maxTTL.
	if entry.hits >= 4 {
		extended := now.Add(c.adaptiveTTL(c.baseTTL, entry.hits))
		if extended.After(entry.expiresAt) {
			entry.expiresAt = extended
		}
	}
	c.order.MoveToFront(elem)
	c.hits++
	return entry.value, true
}

// Set stores a value scoped to tenantID, evicting expired and LRU entries as needed.
func (c *AdaptiveLRUCache) Set(tenantID, key string, value any, ttl time.Duration) {
	scopedKey := tenantID + "\x00" + key
	now := c.clock()
	if ttl <= 0 {
		ttl = c.baseTTL
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if elem, ok := c.items[scopedKey]; ok {
		entry := elem.Value.(*cacheEntry)
		entry.value = value
		entry.hits++
		entry.expiresAt = now.Add(c.adaptiveTTL(ttl, entry.hits))
		c.order.MoveToFront(elem)
		return
	}

	c.evictExpiredLocked(now)
	for c.order.Len() >= c.capacity {
		oldest := c.order.Back()
		if oldest == nil {
			break
		}
		c.removeElement(oldest)
		c.evictions++
	}

	entry := &cacheEntry{
		scopedKey: scopedKey,
		tenantID:  tenantID,
		key:       key,
		value:     value,
		expiresAt: now.Add(c.adaptiveTTL(ttl, 0)),
	}
	elem := c.order.PushFront(entry)
	c.items[scopedKey] = elem
}

// EvictExpired removes all entries whose TTL has elapsed and returns the eviction count.
func (c *AdaptiveLRUCache) EvictExpired() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.evictExpiredLocked(c.clock())
}

func (c *AdaptiveLRUCache) evictExpiredLocked(now time.Time) int {
	evicted := 0
	for elem := c.order.Back(); elem != nil; {
		prev := elem.Prev()
		entry := elem.Value.(*cacheEntry)
		if !now.Before(entry.expiresAt) {
			c.removeElement(elem)
			c.evictions++
			evicted++
		}
		elem = prev
	}
	return evicted
}

func (c *AdaptiveLRUCache) removeElement(elem *list.Element) {
	entry := elem.Value.(*cacheEntry)
	delete(c.items, entry.scopedKey)
	c.order.Remove(elem)
}

// Stats returns a snapshot of cache counters.
func (c *AdaptiveLRUCache) Stats() CacheStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	total := c.hits + c.misses
	var hitRate float64
	if total > 0 {
		hitRate = float64(c.hits) / float64(total)
	}
	return CacheStats{
		Size:      c.order.Len(),
		Hits:      c.hits,
		Misses:    c.misses,
		Evictions: c.evictions,
		HitRate:   hitRate,
	}
}

// Config configures the R28-F21 Service.
type Config struct {
	DB            *bbolt.DB
	MasterSecret  []byte
	Guard         *auth.Guard
	Idempotency   *idempotency.Store
	RateLimiter   *ratelimit.Limiter
	CacheCapacity int
	CacheBaseTTL  time.Duration
	Clock         func() time.Time
}

// Service implements R28-F21 edge caching, request coalescing, streaming telemetry,
// and benchmark persistence backed by ACID bbolt transactions.
type Service struct {
	db              *bbolt.DB
	guard           *auth.Guard
	idem            *idempotency.Store
	limiter         *ratelimit.Limiter
	eventSigningKey []byte
	coalescer       *Singleflight
	cache           *AdaptiveLRUCache
	clock           func() time.Time
	seq             atomic.Int64
}

// NewService constructs and initializes a Service and ensures required bbolt buckets exist.
func NewService(cfg Config) (*Service, error) {
	if cfg.DB == nil {
		return nil, errors.New("f21: bbolt db is required")
	}
	if len(cfg.MasterSecret) == 0 {
		return nil, errors.New("f21: master secret is required")
	}

	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}

	guard := cfg.Guard
	if guard == nil {
		authKey, kErr := vcrypto.DerivePurposeKey(cfg.MasterSecret, "f21-auth-session")
		if kErr != nil {
			return nil, kErr
		}
		var gErr error
		guard, gErr = auth.NewGuard(cfg.DB, authKey)
		if gErr != nil {
			return nil, gErr
		}
	}
	idem := cfg.Idempotency
	if idem == nil {
		var iErr error
		idem, iErr = idempotency.NewStore(cfg.DB)
		if iErr != nil {
			return nil, iErr
		}
	}
	limiter := cfg.RateLimiter
	if limiter == nil {
		limiter = ratelimit.NewLimiter(50, 20)
	}

	eventKey, eErr := vcrypto.DerivePurposeKey(cfg.MasterSecret, "f21-cloudevents-outbox")
	if eErr != nil {
		return nil, eErr
	}

	svc := &Service{
		db:              cfg.DB,
		guard:           guard,
		idem:            idem,
		limiter:         limiter,
		eventSigningKey: eventKey,
		coalescer:       NewSingleflight(),
		cache:           NewAdaptiveLRUCache(cfg.CacheCapacity, cfg.CacheBaseTTL, clock),
		clock:           clock,
	}
	if err := svc.EnsureBuckets(); err != nil {
		return nil, err
	}
	return svc, nil
}

// EnsureBuckets creates the bbolt buckets used by R28-F21.
func (s *Service) EnsureBuckets() error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		if _, err := tx.CreateBucketIfNotExists(bucketBenchmarks); err != nil {
			return err
		}
		if _, err := tx.CreateBucketIfNotExists(bucketOutbox); err != nil {
			return err
		}
		return nil
	})
}

// Guard returns the auth.Guard associated with this service.
func (s *Service) Guard() *auth.Guard { return s.guard }

// Coalescer returns the Singleflight request coalescer.
func (s *Service) Coalescer() *Singleflight { return s.coalescer }

// Cache returns the tenant-scoped adaptive LRU cache.
func (s *Service) Cache() *AdaptiveLRUCache { return s.cache }

func benchmarkKey(tenantID, runID string) []byte {
	return []byte(tenantID + "\x00" + runID)
}

func outboxKey(tenantID, eventID string) []byte {
	return []byte(tenantID + "\x00" + eventID)
}

func (s *Service) nextID(prefix string) string {
	n := s.seq.Add(1)
	raw := fmt.Sprintf("%s-%d-%d", prefix, s.clock().UTC().UnixNano(), n)
	return prefix + "_" + vcrypto.SHA256Hex([]byte(raw))[:16]
}

func (s *Service) buildSignedEvent(tenantID, actorID, action, subject string, payload any) (*OutboxEvent, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	now := s.clock().UTC()
	digest := vcrypto.SHA256Hex(data)
	eventID := s.nextID("evt")
	signInput := fmt.Sprintf("%s|%s|%s|%s|%s|%s", eventID, CloudEventType, tenantID, action, subject, digest)
	sig, _ := vcrypto.SignHMACSHA256(s.eventSigningKey, []byte(signInput))

	return &OutboxEvent{
		ID:              eventID,
		SpecVersion:     "1.0",
		Type:            CloudEventType,
		Source:          CloudEventSource,
		Subject:         subject,
		TenantID:        tenantID,
		ActorID:         actorID,
		Action:          action,
		Time:            now,
		DataContentType: "application/json",
		Data:            data,
		DigestSHA256:    digest,
		SignatureHMAC:   sig,
	}, nil
}

// CreateBenchmark validates, evaluates SLA (>= 40% P95 reduction), and persists a benchmark run
// alongside a signed CloudEvent in a single ACID bbolt transaction.
func (s *Service) CreateBenchmark(_ context.Context, tenantID, actorID string, req CreateBenchmarkRequest) (*BenchmarkRun, error) {
	if tenantID == "" {
		return nil, fmt.Errorf("%w: tenant_id is required", ErrInvalidInput)
	}
	if strings.TrimSpace(req.RouteKey) == "" {
		return nil, fmt.Errorf("%w: route_key is required", ErrInvalidInput)
	}
	if req.CacheHitRate < 0 || req.CacheHitRate > 1 {
		return nil, fmt.Errorf("%w: cache_hit_rate must be between 0 and 1", ErrInvalidInput)
	}
	if req.CoalescedRequests < 0 {
		return nil, fmt.Errorf("%w: coalesced_requests must be >= 0", ErrInvalidInput)
	}

	reductionPct, slaMet, err := EvaluateBenchmark(req.BaselineP95Ms, req.OptimizedP95Ms)
	if err != nil {
		return nil, err
	}

	runID := strings.TrimSpace(req.RunID)
	if runID == "" {
		runID = s.nextID("run")
	}
	now := s.clock().UTC()

	run := &BenchmarkRun{
		RunID:             runID,
		TenantID:          tenantID,
		RouteKey:          strings.TrimSpace(req.RouteKey),
		BaselineP95Ms:     req.BaselineP95Ms,
		OptimizedP95Ms:    req.OptimizedP95Ms,
		ReductionPct:      reductionPct,
		SLAMet:            slaMet,
		CacheHitRate:      req.CacheHitRate,
		CoalescedRequests: req.CoalescedRequests,
		Version:           1,
		CreatedAt:         now,
		UpdatedAt:         now,
	}

	evt, err := s.buildSignedEvent(tenantID, actorID, "benchmark.created", run.RunID, run)
	if err != nil {
		return nil, err
	}

	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketBenchmarks)
		if existing := b.Get(benchmarkKey(tenantID, runID)); existing != nil {
			var cur BenchmarkRun
			if err := json.Unmarshal(existing, &cur); err == nil && cur.DeletedAt != nil {
				return ErrDeleted
			}
			return ErrConflict
		}
		rawRun, err := json.Marshal(run)
		if err != nil {
			return err
		}
		if err := b.Put(benchmarkKey(tenantID, runID), rawRun); err != nil {
			return err
		}
		rawEvt, err := json.Marshal(evt)
		if err != nil {
			return err
		}
		return tx.Bucket(bucketOutbox).Put(outboxKey(tenantID, evt.ID), rawEvt)
	})
	if err != nil {
		return nil, err
	}
	return run, nil
}

// GetBenchmark fetches a single benchmark run scoped to tenantID.
func (s *Service) GetBenchmark(_ context.Context, tenantID, runID string) (*BenchmarkRun, error) {
	if tenantID == "" || runID == "" {
		return nil, ErrNotFound
	}
	var run BenchmarkRun
	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(bucketBenchmarks).Get(benchmarkKey(tenantID, runID))
		if raw == nil {
			return ErrNotFound
		}
		return json.Unmarshal(raw, &run)
	})
	if err != nil {
		return nil, err
	}
	return &run, nil
}

// ListBenchmarks returns all non-deleted benchmark runs for tenantID.
func (s *Service) ListBenchmarks(_ context.Context, tenantID string) ([]*BenchmarkRun, error) {
	prefix := []byte(tenantID + "\x00")
	runs := make([]*BenchmarkRun, 0)
	err := s.db.View(func(tx *bbolt.Tx) error {
		c := tx.Bucket(bucketBenchmarks).Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var run BenchmarkRun
			if err := json.Unmarshal(v, &run); err != nil {
				return err
			}
			if run.DeletedAt == nil {
				runs = append(runs, &run)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return runs, nil
}

// UpdateBenchmark updates a benchmark run with optimistic locking and soft-delete non-resurrection.
func (s *Service) UpdateBenchmark(_ context.Context, tenantID, actorID, runID string, req UpdateBenchmarkRequest) (*BenchmarkRun, error) {
	if req.Version < 1 {
		return nil, fmt.Errorf("%w: version must be >= 1", ErrInvalidInput)
	}

	var updated *BenchmarkRun
	err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketBenchmarks)
		raw := b.Get(benchmarkKey(tenantID, runID))
		if raw == nil {
			return ErrNotFound
		}
		var run BenchmarkRun
		if err := json.Unmarshal(raw, &run); err != nil {
			return err
		}
		if run.DeletedAt != nil {
			return ErrDeleted
		}
		if run.Version != req.Version {
			return ErrConflict
		}

		if req.RouteKey != nil {
			rk := strings.TrimSpace(*req.RouteKey)
			if rk == "" {
				return fmt.Errorf("%w: route_key cannot be empty", ErrInvalidInput)
			}
			run.RouteKey = rk
		}
		if req.BaselineP95Ms != nil {
			run.BaselineP95Ms = *req.BaselineP95Ms
		}
		if req.OptimizedP95Ms != nil {
			run.OptimizedP95Ms = *req.OptimizedP95Ms
		}
		if req.CacheHitRate != nil {
			if *req.CacheHitRate < 0 || *req.CacheHitRate > 1 {
				return fmt.Errorf("%w: cache_hit_rate must be between 0 and 1", ErrInvalidInput)
			}
			run.CacheHitRate = *req.CacheHitRate
		}
		if req.CoalescedRequests != nil {
			if *req.CoalescedRequests < 0 {
				return fmt.Errorf("%w: coalesced_requests must be >= 0", ErrInvalidInput)
			}
			run.CoalescedRequests = *req.CoalescedRequests
		}

		reductionPct, slaMet, err := EvaluateBenchmark(run.BaselineP95Ms, run.OptimizedP95Ms)
		if err != nil {
			return err
		}
		run.ReductionPct = reductionPct
		run.SLAMet = slaMet
		run.Version++
		run.UpdatedAt = s.clock().UTC()

		rawUpdated, err := json.Marshal(&run)
		if err != nil {
			return err
		}
		if err := b.Put(benchmarkKey(tenantID, runID), rawUpdated); err != nil {
			return err
		}
		evt, err := s.buildSignedEvent(tenantID, actorID, "benchmark.updated", run.RunID, &run)
		if err != nil {
			return err
		}
		rawEvt, err := json.Marshal(evt)
		if err != nil {
			return err
		}
		if err := tx.Bucket(bucketOutbox).Put(outboxKey(tenantID, evt.ID), rawEvt); err != nil {
			return err
		}
		cp := run
		updated = &cp
		return nil
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// DeleteBenchmark soft-deletes a benchmark run with optimistic locking and non-resurrection enforcement.
func (s *Service) DeleteBenchmark(_ context.Context, tenantID, actorID, runID string, expectedVersion int64) (*BenchmarkRun, error) {
	if expectedVersion < 1 {
		return nil, fmt.Errorf("%w: version must be >= 1", ErrInvalidInput)
	}

	var deleted *BenchmarkRun
	err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketBenchmarks)
		raw := b.Get(benchmarkKey(tenantID, runID))
		if raw == nil {
			return ErrNotFound
		}
		var run BenchmarkRun
		if err := json.Unmarshal(raw, &run); err != nil {
			return err
		}
		if run.DeletedAt != nil {
			return ErrDeleted
		}
		if run.Version != expectedVersion {
			return ErrConflict
		}

		now := s.clock().UTC()
		run.DeletedAt = &now
		run.Version++
		run.UpdatedAt = now

		rawDeleted, err := json.Marshal(&run)
		if err != nil {
			return err
		}
		if err := b.Put(benchmarkKey(tenantID, runID), rawDeleted); err != nil {
			return err
		}
		evt, err := s.buildSignedEvent(tenantID, actorID, "benchmark.deleted", run.RunID, &run)
		if err != nil {
			return err
		}
		rawEvt, err := json.Marshal(evt)
		if err != nil {
			return err
		}
		if err := tx.Bucket(bucketOutbox).Put(outboxKey(tenantID, evt.ID), rawEvt); err != nil {
			return err
		}
		cp := run
		deleted = &cp
		return nil
	})
	if err != nil {
		return nil, err
	}
	return deleted, nil
}

// ListOutboxEvents returns signed CloudEvents recorded for tenantID.
func (s *Service) ListOutboxEvents(_ context.Context, tenantID string) ([]*OutboxEvent, error) {
	prefix := []byte(tenantID + "\x00")
	events := make([]*OutboxEvent, 0)
	err := s.db.View(func(tx *bbolt.Tx) error {
		c := tx.Bucket(bucketOutbox).Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var evt OutboxEvent
			if err := json.Unmarshal(v, &evt); err != nil {
				return err
			}
			events = append(events, &evt)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return events, nil
}

// CoalesceLookup checks the tenant-scoped adaptive LRU cache first and falls back to
// Singleflight request coalescing on cache miss.
func (s *Service) CoalesceLookup(tenantID, key string, ttl time.Duration, forceMiss bool, loader func() (string, error)) (CoalesceResponse, error) {
	if !forceMiss {
		if val, ok := s.cache.Get(tenantID, key); ok {
			cs := s.cache.Stats()
			sf := s.coalescer.Stats()
			return CoalesceResponse{
				TenantID:          tenantID,
				Key:               key,
				Value:             fmt.Sprint(val),
				CacheHit:          true,
				Coalesced:         false,
				CacheHitRate:      cs.HitRate,
				CoalescedRequests: sf.CoalescedRequests,
				CacheSize:         cs.Size,
				Evictions:         cs.Evictions,
			}, nil
		}
	}

	val, err, coalesced := s.coalescer.Do(tenantID, key, func() (any, error) {
		v, err := loader()
		if err != nil {
			return nil, err
		}
		s.cache.Set(tenantID, key, v, ttl)
		return v, nil
	})
	if err != nil {
		return CoalesceResponse{}, err
	}

	cs := s.cache.Stats()
	sf := s.coalescer.Stats()
	return CoalesceResponse{
		TenantID:          tenantID,
		Key:               key,
		Value:             fmt.Sprint(val),
		CacheHit:          false,
		Coalesced:         coalesced,
		CacheHitRate:      cs.HitRate,
		CoalescedRequests: sf.CoalescedRequests,
		CacheSize:         cs.Size,
		Evictions:         cs.Evictions,
	}, nil
}

// Handler returns an http.Handler serving both CanonicalRoute and AliasRoute.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	for _, base := range []string{CanonicalRoute, AliasRoute} {
		mux.HandleFunc(base+"/benchmarks", s.handleBenchmarksCollection)
		mux.HandleFunc(base+"/benchmarks/", s.handleBenchmarkItem)
		mux.HandleFunc(base+"/coalesce", s.handleCoalesce)
		mux.HandleFunc(base+"/stream", s.handleStream)
	}
	protected := s.guard.Middleware(nil, mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		protected.ServeHTTP(w, r)
	})
}

func principalFromRequest(r *http.Request) (tenantID, actorID string, ok bool) {
	p, found := auth.PrincipalFromContext(r.Context())
	if !found || p.TenantID == "" {
		return "", "", false
	}
	return p.TenantID, p.ActorID, true
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (s *Service) allowTenant(w http.ResponseWriter, tenantID string) bool {
	if allowed, _ := s.limiter.Allow(tenantID); s.limiter != nil && !allowed {
		auth.WriteJSONError(w, http.StatusTooManyRequests, "rate_limited", "tenant rate limit exceeded")
		return false
	}
	return true
}

func readBodyLimited(r *http.Request) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes+1))
}

func extractRunID(path string) string {
	for _, base := range []string{CanonicalRoute, AliasRoute} {
		prefix := base + "/benchmarks/"
		if strings.HasPrefix(path, prefix) {
			id := strings.TrimPrefix(path, prefix)
			if strings.Contains(id, "/") {
				return ""
			}
			return strings.TrimSpace(id)
		}
	}
	return ""
}

func (s *Service) handleBenchmarksCollection(w http.ResponseWriter, r *http.Request) {
	tenantID, actorID, ok := principalFromRequest(r)
	if !ok {
		auth.WriteJSONError(w, http.StatusUnauthorized, "unauthorized", "missing authenticated principal")
		return
	}
	if !s.allowTenant(w, tenantID) {
		return
	}

	switch r.Method {
	case http.MethodGet:
		runs, err := s.ListBenchmarks(r.Context(), tenantID)
		if err != nil {
			auth.WriteJSONError(w, http.StatusInternalServerError, "internal_error", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": runs, "count": len(runs)})

	case http.MethodPost:
		body, err := readBodyLimited(r)
		if err != nil || len(body) > maxRequestBodyBytes {
			auth.WriteJSONError(w, http.StatusBadRequest, "invalid_body", "request body invalid or too large")
			return
		}
		idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
		reqHash := vcrypto.SHA256Hex(body)
		if idemKey != "" && s.idem != nil {
			rec, hit, err := s.idem.Lookup(tenantID, "f21:benchmarks", idemKey, []byte(reqHash))
			if errors.Is(err, idempotency.ErrConflict) {
				auth.WriteJSONError(w, http.StatusConflict, "idempotency_conflict", "idempotency key reused with different payload")
				return
			}
			if err != nil {
				auth.WriteJSONError(w, http.StatusInternalServerError, "internal_error", err.Error())
				return
			}
			if hit {
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Idempotency-Replayed", "true")
				status := rec.StatusCode
				if status == 0 {
					status = http.StatusOK
				}
				w.WriteHeader(status)
				_, _ = w.Write(rec.ResponseBody)
				return
			}
		}

		var req CreateBenchmarkRequest
		if err := json.Unmarshal(body, &req); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "invalid_json", "malformed JSON payload")
			return
		}

		run, err := s.CreateBenchmark(r.Context(), tenantID, actorID, req)
		if err != nil {
			writeDomainError(w, err)
			return
		}

		respBytes, err := json.Marshal(run)
		if err != nil {
			auth.WriteJSONError(w, http.StatusInternalServerError, "internal_error", err.Error())
			return
		}
		if idemKey != "" && s.idem != nil {
			if err := s.idem.Save(tenantID, "f21:benchmarks", idemKey, []byte(reqHash), http.StatusCreated, respBytes, idempotency.DefaultTTL); err != nil {
				if errors.Is(err, idempotency.ErrConflict) {
					auth.WriteJSONError(w, http.StatusConflict, "idempotency_conflict", "idempotency key reused with different payload")
					return
				}
			}
		}

		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(respBytes)

	default:
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
	}
}

func (s *Service) handleBenchmarkItem(w http.ResponseWriter, r *http.Request) {
	tenantID, actorID, ok := principalFromRequest(r)
	if !ok {
		auth.WriteJSONError(w, http.StatusUnauthorized, "unauthorized", "missing authenticated principal")
		return
	}
	if !s.allowTenant(w, tenantID) {
		return
	}

	runID := extractRunID(r.URL.Path)
	if runID == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "invalid_run_id", "missing or invalid run_id")
		return
	}

	switch r.Method {
	case http.MethodGet:
		run, err := s.GetBenchmark(r.Context(), tenantID, runID)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, run)

	case http.MethodPut, http.MethodPatch:
		body, err := readBodyLimited(r)
		if err != nil || len(body) > maxRequestBodyBytes {
			auth.WriteJSONError(w, http.StatusBadRequest, "invalid_body", "request body invalid or too large")
			return
		}
		var req UpdateBenchmarkRequest
		if err := json.Unmarshal(body, &req); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "invalid_json", "malformed JSON payload")
			return
		}
		run, err := s.UpdateBenchmark(r.Context(), tenantID, actorID, runID, req)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, run)

	case http.MethodDelete:
		verStr := r.URL.Query().Get("version")
		if verStr == "" {
			verStr = r.Header.Get("If-Match")
		}
		ver, err := strconv.ParseInt(strings.Trim(verStr, `"`), 10, 64)
		if err != nil || ver < 1 {
			auth.WriteJSONError(w, http.StatusBadRequest, "invalid_version", "valid version query param or If-Match header is required")
			return
		}
		run, err := s.DeleteBenchmark(r.Context(), tenantID, actorID, runID, ver)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, run)

	default:
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
	}
}

func (s *Service) handleCoalesce(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := principalFromRequest(r)
	if !ok {
		auth.WriteJSONError(w, http.StatusUnauthorized, "unauthorized", "missing authenticated principal")
		return
	}
	if !s.allowTenant(w, tenantID) {
		return
	}
	if r.Method != http.MethodPost {
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}

	body, err := readBodyLimited(r)
	if err != nil || len(body) > maxRequestBodyBytes {
		auth.WriteJSONError(w, http.StatusBadRequest, "invalid_body", "request body invalid or too large")
		return
	}
	var req CoalesceRequest
	if err := json.Unmarshal(body, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "invalid_json", "malformed JSON payload")
		return
	}
	key := strings.TrimSpace(req.Key)
	if key == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "invalid_key", "key is required")
		return
	}
	ttl := time.Duration(req.TTLSeconds) * time.Second

	resp, err := s.CoalesceLookup(tenantID, key, ttl, req.ForceMiss, func() (string, error) {
		if req.Value != "" {
			return req.Value, nil
		}
		return "origin:" + tenantID + ":" + key, nil
	})
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "coalesce_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Service) handleStream(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := principalFromRequest(r)
	if !ok {
		auth.WriteJSONError(w, http.StatusUnauthorized, "unauthorized", "missing authenticated principal")
		return
	}
	if !s.allowTenant(w, tenantID) {
		return
	}
	if r.Method != http.MethodGet {
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}

	count := 3
	if raw := r.URL.Query().Get("count"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 20 {
			auth.WriteJSONError(w, http.StatusBadRequest, "invalid_count", "count must be between 1 and 20")
			return
		}
		count = n
	}

	routeKey := strings.TrimSpace(r.URL.Query().Get("route_key"))
	if routeKey == "" {
		routeKey = AliasRoute + "/benchmarks"
	}

	useSSE := strings.EqualFold(r.URL.Query().Get("format"), "sse") ||
		strings.Contains(r.Header.Get("Accept"), "text/event-stream")

	if useSSE {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	} else {
		w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)

	flusher, canFlush := w.(http.Flusher)
	cs := s.cache.Stats()
	sf := s.coalescer.Stats()

	for i := 1; i <= count; i++ {
		if r.Context().Err() != nil {
			return
		}
		baseline := 100.0
		optimized := 55.0 - float64(i)*2.0
		if optimized < 20.0 {
			optimized = 20.0
		}
		reduction, slaMet, _ := EvaluateBenchmark(baseline, optimized)
		frame := TelemetryFrame{
			Sequence:          i,
			TenantID:          tenantID,
			RouteKey:          routeKey,
			BaselineP95Ms:     baseline,
			OptimizedP95Ms:    optimized,
			ReductionPct:      reduction,
			SLAMet:            slaMet,
			CacheHitRate:      cs.HitRate,
			CoalescedRequests: sf.CoalescedRequests,
			Timestamp:         s.clock().UTC(),
		}
		raw, err := json.Marshal(frame)
		if err != nil {
			return
		}
		if useSSE {
			_, _ = fmt.Fprintf(w, "event: telemetry\ndata: %s\n\n", raw)
		} else {
			_, _ = fmt.Fprintf(w, "%s\n", raw)
		}
		if canFlush {
			flusher.Flush()
		}
	}
}

func writeDomainError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrInvalidInput):
		auth.WriteJSONError(w, http.StatusBadRequest, "invalid_input", err.Error())
	case errors.Is(err, ErrNotFound):
		auth.WriteJSONError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, ErrDeleted):
		auth.WriteJSONError(w, http.StatusConflict, "deleted_non_resurrectable", err.Error())
	case errors.Is(err, ErrConflict):
		auth.WriteJSONError(w, http.StatusConflict, "version_conflict", err.Error())
	default:
		auth.WriteJSONError(w, http.StatusInternalServerError, "internal_error", err.Error())
	}
}
