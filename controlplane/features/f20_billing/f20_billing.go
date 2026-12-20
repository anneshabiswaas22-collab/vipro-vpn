// Package f20billing implements R28-F20 (Stripe/Usage Metering & Self-Serve Billing).
// Part of #2 (R28-F20), Refs #18
package f20billing

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"go.etcd.io/bbolt"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	vcrypto "github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/resilienthttp"
)

const (
	CanonicalRoute      = "/api/v2/vipro_vpn/stripe-usage-metering-self-serve-billing"
	AliasRoute          = "/api/v2/vipro_vpn/billing-metering"
	CloudEventType      = "com.aether.r28.stripe_usage_metering_self_serve_billing.v1"
	ProviderUnavailable = "OWN14_PROVIDER_UNAVAILABLE"

	bucketEntitlements = "f20_entitlements"
	bucketUsageLedger  = "f20_usage_ledger"
	bucketStripeEvents = "f20_stripe_events"
	bucketMeta         = "f20_meta"

	metaKeySeq      = "ledger_seq"
	metaKeyLastHash = "ledger_last_hash"
	genesisHash     = "0000000000000000000000000000000000000000000000000000000000000000"
)

var (
	ErrNotFound         = errors.New("entitlement not found")
	ErrConflict         = errors.New("optimistic locking version conflict")
	ErrDeleted          = errors.New("entitlement is soft-deleted")
	ErrValidation       = errors.New("validation failed")
	ErrInvalidSignature = errors.New("invalid stripe webhook signature")
)

type tierDefaults struct {
	SeatLimit        int
	BandwidthGBLimit float64
}

var planDefaults = map[string]tierDefaults{
	"free":       {SeatLimit: 5, BandwidthGBLimit: 100},
	"pro":        {SeatLimit: 50, BandwidthGBLimit: 2500},
	"enterprise": {SeatLimit: 500, BandwidthGBLimit: 50000},
}

// Entitlement represents a tenant billing entitlement stored in bbolt.
type Entitlement struct {
	EntitlementID    string     `json:"entitlement_id"`
	TenantID         string     `json:"tenant_id"`
	PlanTier         string     `json:"plan_tier"`
	SeatLimit        int        `json:"seat_limit"`
	BandwidthGBLimit float64    `json:"bandwidth_gb_limit"`
	ActiveSeats      int        `json:"active_seats"`
	UsedBandwidthGB  float64    `json:"used_bandwidth_gb"`
	Status           string     `json:"status"`
	StripeCustomerID string     `json:"stripe_customer_id"`
	Version          int        `json:"version"`
	DeletedAt        *time.Time `json:"deleted_at,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

// UsageEntry is an immutable append-only usage ledger record with hash chaining.
type UsageEntry struct {
	EntryID        string    `json:"entry_id"`
	Seq            uint64    `json:"seq"`
	TenantID       string    `json:"tenant_id"`
	EntitlementID  string    `json:"entitlement_id"`
	MetricName     string    `json:"metric_name"`
	Quantity       float64   `json:"quantity"`
	WindowStart    time.Time `json:"window_start"`
	WindowEnd      time.Time `json:"window_end"`
	CloudEventType string    `json:"cloud_event_type"`
	PrevHash       string    `json:"prev_hash"`
	EntryHash      string    `json:"entry_hash"`
	HMACSignature  string    `json:"hmac_signature"`
	RecordedAt     time.Time `json:"recorded_at"`
}

// UsageAggregate summarizes usage ledger records across a requested time window.
type UsageAggregate struct {
	TenantID         string             `json:"tenant_id"`
	EntitlementID    string             `json:"entitlement_id"`
	WindowStart      time.Time          `json:"window_start"`
	WindowEnd        time.Time          `json:"window_end"`
	TotalBandwidthGB float64            `json:"total_bandwidth_gb"`
	TotalSeats       float64            `json:"total_seats"`
	EntryCount       int                `json:"entry_count"`
	Metrics          map[string]float64 `json:"metrics"`
}

// CreateEntitlementRequest holds inputs to provision a billing entitlement.
type CreateEntitlementRequest struct {
	EntitlementID    string  `json:"entitlement_id,omitempty"`
	PlanTier         string  `json:"plan_tier"`
	SeatLimit        int     `json:"seat_limit,omitempty"`
	BandwidthGBLimit float64 `json:"bandwidth_gb_limit,omitempty"`
	StripeCustomerID string  `json:"stripe_customer_id,omitempty"`
}

// UpdateEntitlementRequest holds inputs to modify a billing entitlement.
type UpdateEntitlementRequest struct {
	PlanTier         string   `json:"plan_tier,omitempty"`
	SeatLimit        *int     `json:"seat_limit,omitempty"`
	BandwidthGBLimit *float64 `json:"bandwidth_gb_limit,omitempty"`
	Status           string   `json:"status,omitempty"`
	StripeCustomerID *string  `json:"stripe_customer_id,omitempty"`
	Version          int      `json:"version"`
}

// RecordUsageRequest holds inputs to append a metered usage event.
type RecordUsageRequest struct {
	EntryID       string    `json:"entry_id,omitempty"`
	EntitlementID string    `json:"entitlement_id"`
	MetricName    string    `json:"metric_name"`
	Quantity      float64   `json:"quantity"`
	WindowStart   time.Time `json:"window_start"`
	WindowEnd     time.Time `json:"window_end"`
}

// StripeWebhookEvent represents a verified Stripe billing webhook payload.
type StripeWebhookEvent struct {
	ID               string `json:"id"`
	Type             string `json:"type"`
	TenantID         string `json:"tenant_id"`
	EntitlementID    string `json:"entitlement_id"`
	PlanTier         string `json:"plan_tier,omitempty"`
	Status           string `json:"status,omitempty"`
	StripeCustomerID string `json:"stripe_customer_id,omitempty"`
}

// StripeWebhookResult reports the outcome of handling a Stripe webhook.
type StripeWebhookResult struct {
	EventID      string       `json:"event_id"`
	EventType    string       `json:"event_type"`
	Deduplicated bool         `json:"deduplicated"`
	Entitlement  *Entitlement `json:"entitlement,omitempty"`
	CloudEvent   string       `json:"cloud_event_type"`
}

// SyncResult reports the outcome of syncing metering telemetry to OWN-14.
type SyncResult struct {
	TenantID       string    `json:"tenant_id"`
	Status         string    `json:"status"`
	Degraded       bool      `json:"degraded"`
	ErrorCode      string    `json:"error_code,omitempty"`
	SyncedEntries  int       `json:"synced_entries"`
	CloudEventType string    `json:"cloud_event_type"`
	SyncedAt       time.Time `json:"synced_at"`
}

// Config configures the F20 billing service.
type Config struct {
	DB            *bbolt.DB
	MasterKey     []byte
	AuthGuard     *auth.Guard
	IdemStore     *idempotency.Store
	Limiter       *ratelimit.Limiter
	HTTPClient    *resilienthttp.Client
	StripeSecret  string
	OWN14Endpoint string
	NowFn         func() time.Time
}

// Service implements ACID bbolt-backed billing entitlements, usage metering,
// Stripe webhook verification, and OWN-14 telemetry sync.
type Service struct {
	db            *bbolt.DB
	ledgerKey     []byte
	authGuard     *auth.Guard
	idemStore     *idempotency.Store
	limiter       *ratelimit.Limiter
	httpClient    *resilienthttp.Client
	stripeSecret  string
	own14Endpoint string
	nowFn         func() time.Time

	cacheMu sync.RWMutex
	cache   map[string]Entitlement // read-through cache over bbolt for <10ms checks
}

// NewService creates and initializes the F20 billing service and its bbolt buckets.
func NewService(cfg Config) (*Service, error) {
	if cfg.DB == nil {
		return nil, errors.New("f20billing: bbolt db is required")
	}
	if len(cfg.MasterKey) == 0 {
		return nil, errors.New("f20billing: master key is required")
	}
	nowFn := cfg.NowFn
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	guard := cfg.AuthGuard
	if guard == nil {
		var gErr error
		guard, gErr = auth.NewGuard(cfg.DB, cfg.MasterKey)
		if gErr != nil {
			return nil, gErr
		}
	}
	idem := cfg.IdemStore
	if idem == nil {
		var iErr error
		idem, iErr = idempotency.NewStore(cfg.DB)
		if iErr != nil {
			return nil, iErr
		}
	}
	limiter := cfg.Limiter
	if limiter == nil {
		limiter = ratelimit.NewLimiter(50, 100)
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = resilienthttp.NewClient(resilienthttp.Config{
			ProviderCode:   ProviderUnavailable,
			ConnectTimeout: 2 * time.Second,
			RequestTimeout: 3 * time.Second,
			MaxRetries:     1,
			FailureLimit:   3,
			Window:         30 * time.Second,
			BaseBackoff:    50 * time.Millisecond,
		})
	}

	err := cfg.DB.Update(func(tx *bbolt.Tx) error {
		for _, name := range []string{bucketEntitlements, bucketUsageLedger, bucketStripeEvents, bucketMeta} {
			if _, err := tx.CreateBucketIfNotExists([]byte(name)); err != nil {
				return err
			}
		}
		meta := tx.Bucket([]byte(bucketMeta))
		if meta.Get([]byte(metaKeyLastHash)) == nil {
			if err := meta.Put([]byte(metaKeyLastHash), []byte(genesisHash)); err != nil {
				return err
			}
		}
		if meta.Get([]byte(metaKeySeq)) == nil {
			var buf [8]byte
			binary.BigEndian.PutUint64(buf[:], 0)
			if err := meta.Put([]byte(metaKeySeq), buf[:]); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("f20billing: init buckets: %w", err)
	}

	return &Service{
		db:            cfg.DB,
		ledgerKey:     mustDeriveKey(cfg.MasterKey, "f20-usage-ledger-hmac"),
		authGuard:     guard,
		idemStore:     idem,
		limiter:       limiter,
		httpClient:    httpClient,
		stripeSecret:  cfg.StripeSecret,
		own14Endpoint: cfg.OWN14Endpoint,
		nowFn:         nowFn,
		cache:         make(map[string]Entitlement),
	}, nil
}

// ComputeStripeSignature computes the Stripe HMAC-SHA256 signature for timestamp.payload.
func ComputeStripeSignature(secret, timestamp string, payload []byte) string {
	if secret == "" {
		return ""
	}
	signed := make([]byte, 0, len(timestamp)+1+len(payload))
	signed = append(signed, timestamp...)
	signed = append(signed, '.')
	signed = append(signed, payload...)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(signed)
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyStripeSignature performs constant-time HMAC-SHA256 verification of a Stripe webhook.
func VerifyStripeSignature(secret, timestamp string, payload []byte, sigHex string) bool {
	if secret == "" || timestamp == "" || sigHex == "" {
		return false
	}
	expected := ComputeStripeSignature(secret, timestamp, payload)
	if expected == "" {
		return false
	}
	return vcrypto.ConstantTimeEqual([]byte(strings.ToLower(expected)), []byte(strings.ToLower(sigHex)))
}

func entitlementKey(tenantID, entitlementID string) string {
	return tenantID + ":" + entitlementID
}

func seqKey(seq uint64) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], seq)
	return buf[:]
}

func computeEntryHash(e *UsageEntry) string {
	canonical := fmt.Sprintf("%d|%s|%s|%s|%.6f|%s|%s|%s|%s",
		e.Seq,
		e.TenantID,
		e.EntitlementID,
		e.MetricName,
		e.Quantity,
		e.WindowStart.UTC().Format(time.RFC3339Nano),
		e.WindowEnd.UTC().Format(time.RFC3339Nano),
		e.CloudEventType,
		e.PrevHash,
	)
	return vcrypto.SHA256Hex([]byte(canonical))
}

func (s *Service) cacheSet(e *Entitlement) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	s.cache[entitlementKey(e.TenantID, e.EntitlementID)] = *e
}

func (s *Service) cacheGet(tenantID, entitlementID string) (*Entitlement, bool) {
	s.cacheMu.RLock()
	defer s.cacheMu.RUnlock()
	e, ok := s.cache[entitlementKey(tenantID, entitlementID)]
	if !ok {
		return nil, false
	}
	cp := e
	return &cp, true
}

func (s *Service) cacheDelete(tenantID, entitlementID string) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	delete(s.cache, entitlementKey(tenantID, entitlementID))
}

// CreateEntitlement provisions a new billing entitlement in bbolt.
func (s *Service) CreateEntitlement(_ context.Context, tenantID string, req CreateEntitlementRequest) (*Entitlement, error) {
	if tenantID == "" {
		return nil, fmt.Errorf("%w: tenant_id is required", ErrValidation)
	}
	defaults, ok := planDefaults[req.PlanTier]
	if !ok {
		return nil, fmt.Errorf("%w: plan_tier must be free, pro, or enterprise", ErrValidation)
	}
	seatLimit := req.SeatLimit
	if seatLimit <= 0 {
		seatLimit = defaults.SeatLimit
	}
	bwLimit := req.BandwidthGBLimit
	if bwLimit <= 0 {
		bwLimit = defaults.BandwidthGBLimit
	}
	now := s.nowFn().UTC()
	entID := strings.TrimSpace(req.EntitlementID)
	if entID == "" {
		entID = "ent-" + vcrypto.SHA256Hex([]byte(fmt.Sprintf("%s|%s|%d", tenantID, req.PlanTier, now.UnixNano())))[:16]
	}

	var created Entitlement
	err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucketEntitlements))
		key := []byte(entitlementKey(tenantID, entID))
		if existing := b.Get(key); existing != nil {
			var prev Entitlement
			if err := json.Unmarshal(existing, &prev); err == nil && prev.DeletedAt != nil {
				return ErrDeleted
			}
			return fmt.Errorf("%w: entitlement already exists", ErrConflict)
		}
		created = Entitlement{
			EntitlementID:    entID,
			TenantID:         tenantID,
			PlanTier:         req.PlanTier,
			SeatLimit:        seatLimit,
			BandwidthGBLimit: bwLimit,
			ActiveSeats:      0,
			UsedBandwidthGB:  0,
			Status:           "active",
			StripeCustomerID: req.StripeCustomerID,
			Version:          1,
			CreatedAt:        now,
			UpdatedAt:        now,
		}
		raw, err := json.Marshal(&created)
		if err != nil {
			return err
		}
		return b.Put(key, raw)
	})
	if err != nil {
		return nil, err
	}
	s.cacheSet(&created)
	return &created, nil
}

// GetEntitlement returns an entitlement using the read-through cache backed by bbolt.
func (s *Service) GetEntitlement(_ context.Context, tenantID, entitlementID string) (*Entitlement, error) {
	if tenantID == "" || entitlementID == "" {
		return nil, fmt.Errorf("%w: tenant_id and entitlement_id are required", ErrValidation)
	}
	if cached, ok := s.cacheGet(tenantID, entitlementID); ok {
		return cached, nil
	}
	var e Entitlement
	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket([]byte(bucketEntitlements)).Get([]byte(entitlementKey(tenantID, entitlementID)))
		if raw == nil {
			return ErrNotFound
		}
		return json.Unmarshal(raw, &e)
	})
	if err != nil {
		return nil, err
	}
	s.cacheSet(&e)
	return &e, nil
}

// ListEntitlements returns all entitlements belonging to tenantID.
func (s *Service) ListEntitlements(_ context.Context, tenantID string) ([]*Entitlement, error) {
	prefix := []byte(tenantID + ":")
	out := make([]*Entitlement, 0)
	err := s.db.View(func(tx *bbolt.Tx) error {
		c := tx.Bucket([]byte(bucketEntitlements)).Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var e Entitlement
			if err := json.Unmarshal(v, &e); err != nil {
				return err
			}
			out = append(out, &e)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// UpdateEntitlement updates an entitlement enforcing optimistic locking and soft-delete non-resurrection.
func (s *Service) UpdateEntitlement(_ context.Context, tenantID, entitlementID string, req UpdateEntitlementRequest) (*Entitlement, error) {
	if tenantID == "" || entitlementID == "" {
		return nil, fmt.Errorf("%w: tenant_id and entitlement_id are required", ErrValidation)
	}
	if req.Version < 1 {
		return nil, fmt.Errorf("%w: version >= 1 is required", ErrValidation)
	}

	var updated Entitlement
	err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucketEntitlements))
		key := []byte(entitlementKey(tenantID, entitlementID))
		raw := b.Get(key)
		if raw == nil {
			return ErrNotFound
		}
		if err := json.Unmarshal(raw, &updated); err != nil {
			return err
		}
		if updated.DeletedAt != nil || updated.Status == "deleted" {
			return ErrDeleted
		}
		if updated.Version != req.Version {
			return ErrConflict
		}
		if req.PlanTier != "" {
			defaults, ok := planDefaults[req.PlanTier]
			if !ok {
				return fmt.Errorf("%w: invalid plan_tier", ErrValidation)
			}
			updated.PlanTier = req.PlanTier
			if req.SeatLimit == nil {
				updated.SeatLimit = defaults.SeatLimit
			}
			if req.BandwidthGBLimit == nil {
				updated.BandwidthGBLimit = defaults.BandwidthGBLimit
			}
		}
		if req.SeatLimit != nil {
			if *req.SeatLimit < 0 {
				return fmt.Errorf("%w: seat_limit cannot be negative", ErrValidation)
			}
			updated.SeatLimit = *req.SeatLimit
		}
		if req.BandwidthGBLimit != nil {
			if *req.BandwidthGBLimit < 0 {
				return fmt.Errorf("%w: bandwidth_gb_limit cannot be negative", ErrValidation)
			}
			updated.BandwidthGBLimit = *req.BandwidthGBLimit
		}
		if req.Status != "" {
			switch req.Status {
			case "active", "past_due", "suspended":
				updated.Status = req.Status
			default:
				return fmt.Errorf("%w: invalid status", ErrValidation)
			}
		}
		if req.StripeCustomerID != nil {
			updated.StripeCustomerID = *req.StripeCustomerID
		}
		updated.Version++
		updated.UpdatedAt = s.nowFn().UTC()

		buf, err := json.Marshal(&updated)
		if err != nil {
			return err
		}
		return b.Put(key, buf)
	})
	if err != nil {
		return nil, err
	}
	s.cacheSet(&updated)
	return &updated, nil
}

// DeleteEntitlement soft-deletes an entitlement, preventing resurrection.
func (s *Service) DeleteEntitlement(_ context.Context, tenantID, entitlementID string, version int) (*Entitlement, error) {
	if tenantID == "" || entitlementID == "" {
		return nil, fmt.Errorf("%w: tenant_id and entitlement_id are required", ErrValidation)
	}
	if version < 1 {
		return nil, fmt.Errorf("%w: version >= 1 is required", ErrValidation)
	}

	var deleted Entitlement
	err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucketEntitlements))
		key := []byte(entitlementKey(tenantID, entitlementID))
		raw := b.Get(key)
		if raw == nil {
			return ErrNotFound
		}
		if err := json.Unmarshal(raw, &deleted); err != nil {
			return err
		}
		if deleted.DeletedAt != nil || deleted.Status == "deleted" {
			return ErrDeleted
		}
		if deleted.Version != version {
			return ErrConflict
		}
		now := s.nowFn().UTC()
		deleted.DeletedAt = &now
		deleted.Status = "deleted"
		deleted.Version++
		deleted.UpdatedAt = now
		buf, err := json.Marshal(&deleted)
		if err != nil {
			return err
		}
		return b.Put(key, buf)
	})
	if err != nil {
		return nil, err
	}
	s.cacheSet(&deleted)
	return &deleted, nil
}

// RecordUsage appends an immutable hash-chained usage entry and updates the entitlement atomically.
func (s *Service) RecordUsage(_ context.Context, tenantID string, req RecordUsageRequest) (*UsageEntry, error) {
	if tenantID == "" || req.EntitlementID == "" {
		return nil, fmt.Errorf("%w: tenant_id and entitlement_id are required", ErrValidation)
	}
	if req.MetricName != "bandwidth_gb" && req.MetricName != "seat_count" {
		return nil, fmt.Errorf("%w: metric_name must be bandwidth_gb or seat_count", ErrValidation)
	}
	if req.Quantity < 0 {
		return nil, fmt.Errorf("%w: quantity cannot be negative", ErrValidation)
	}
	if req.WindowEnd.Before(req.WindowStart) {
		return nil, fmt.Errorf("%w: window_end must not precede window_start", ErrValidation)
	}

	var entry UsageEntry
	var updatedEnt Entitlement
	err := s.db.Update(func(tx *bbolt.Tx) error {
		eb := tx.Bucket([]byte(bucketEntitlements))
		eKey := []byte(entitlementKey(tenantID, req.EntitlementID))
		rawEnt := eb.Get(eKey)
		if rawEnt == nil {
			return ErrNotFound
		}
		if err := json.Unmarshal(rawEnt, &updatedEnt); err != nil {
			return err
		}
		if updatedEnt.DeletedAt != nil || updatedEnt.Status == "deleted" {
			return ErrDeleted
		}

		meta := tx.Bucket([]byte(bucketMeta))
		seqBytes := meta.Get([]byte(metaKeySeq))
		seq := binary.BigEndian.Uint64(seqBytes) + 1
		prevHash := string(meta.Get([]byte(metaKeyLastHash)))
		if prevHash == "" {
			prevHash = genesisHash
		}

		now := s.nowFn().UTC()
		entryID := strings.TrimSpace(req.EntryID)
		if entryID == "" {
			entryID = fmt.Sprintf("use-%06d-%s", seq, vcrypto.SHA256Hex([]byte(fmt.Sprintf("%s|%d", tenantID, now.UnixNano())))[:8])
		}

		entry = UsageEntry{
			EntryID:        entryID,
			Seq:            seq,
			TenantID:       tenantID,
			EntitlementID:  req.EntitlementID,
			MetricName:     req.MetricName,
			Quantity:       req.Quantity,
			WindowStart:    req.WindowStart.UTC(),
			WindowEnd:      req.WindowEnd.UTC(),
			CloudEventType: CloudEventType,
			PrevHash:       prevHash,
			RecordedAt:     now,
		}
		entry.EntryHash = computeEntryHash(&entry)
		entry.HMACSignature, _ = vcrypto.SignHMACSHA256(s.ledgerKey, []byte(entry.EntryHash))

		rawEntry, err := json.Marshal(&entry)
		if err != nil {
			return err
		}
		if err := tx.Bucket([]byte(bucketUsageLedger)).Put(seqKey(seq), rawEntry); err != nil {
			return err
		}
		if err := meta.Put([]byte(metaKeySeq), seqKey(seq)); err != nil {
			return err
		}
		if err := meta.Put([]byte(metaKeyLastHash), []byte(entry.EntryHash)); err != nil {
			return err
		}

		if req.MetricName == "bandwidth_gb" {
			updatedEnt.UsedBandwidthGB += req.Quantity
		} else {
			updatedEnt.ActiveSeats = int(req.Quantity)
		}
		updatedEnt.Version++
		updatedEnt.UpdatedAt = now
		rawUpdated, err := json.Marshal(&updatedEnt)
		if err != nil {
			return err
		}
		return eb.Put(eKey, rawUpdated)
	})
	if err != nil {
		return nil, err
	}
	s.cacheSet(&updatedEnt)
	return &entry, nil
}

// AggregateUsage computes windowed usage totals for a tenant and optional entitlement.
func (s *Service) AggregateUsage(tenantID, entitlementID string, windowStart, windowEnd time.Time) (*UsageAggregate, error) {
	if tenantID == "" {
		return nil, fmt.Errorf("%w: tenant_id is required", ErrValidation)
	}
	if windowEnd.Before(windowStart) {
		return nil, fmt.Errorf("%w: window_end must not precede window_start", ErrValidation)
	}
	agg := &UsageAggregate{
		TenantID:      tenantID,
		EntitlementID: entitlementID,
		WindowStart:   windowStart.UTC(),
		WindowEnd:     windowEnd.UTC(),
		Metrics:       make(map[string]float64),
	}
	err := s.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket([]byte(bucketUsageLedger)).ForEach(func(_, v []byte) error {
			var e UsageEntry
			if err := json.Unmarshal(v, &e); err != nil {
				return err
			}
			if e.TenantID != tenantID {
				return nil
			}
			if entitlementID != "" && e.EntitlementID != entitlementID {
				return nil
			}
			// Include entries whose window overlaps [windowStart, windowEnd].
			if e.WindowEnd.Before(agg.WindowStart) || e.WindowStart.After(agg.WindowEnd) {
				return nil
			}
			agg.EntryCount++
			agg.Metrics[e.MetricName] += e.Quantity
			switch e.MetricName {
			case "bandwidth_gb":
				agg.TotalBandwidthGB += e.Quantity
			case "seat_count":
				agg.TotalSeats += e.Quantity
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return agg, nil
}

// VerifyLedgerIntegrity validates the full hash chain and HMAC signatures of the usage ledger.
func (s *Service) VerifyLedgerIntegrity() (int, error) {
	count := 0
	err := s.db.View(func(tx *bbolt.Tx) error {
		prevHash := genesisHash
		var expectedSeq uint64 = 1
		c := tx.Bucket([]byte(bucketUsageLedger)).Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			var e UsageEntry
			if err := json.Unmarshal(v, &e); err != nil {
				return fmt.Errorf("ledger decode error at seq %d: %w", expectedSeq, err)
			}
			if e.Seq != expectedSeq {
				return fmt.Errorf("ledger sequence gap: expected %d got %d", expectedSeq, e.Seq)
			}
			if !vcrypto.ConstantTimeEqual([]byte(e.PrevHash), []byte(prevHash)) {
				return fmt.Errorf("ledger prev_hash mismatch at seq %d", e.Seq)
			}
			recomputed := computeEntryHash(&e)
			if !vcrypto.ConstantTimeEqual([]byte(e.EntryHash), []byte(recomputed)) {
				return fmt.Errorf("ledger entry_hash mismatch at seq %d", e.Seq)
			}
			if !vcrypto.VerifyHMACSHA256(s.ledgerKey, []byte(e.EntryHash), e.HMACSignature) {
				return fmt.Errorf("ledger hmac_signature mismatch at seq %d", e.Seq)
			}
			prevHash = e.EntryHash
			expectedSeq++
			count++
		}
		return nil
	})
	if err != nil {
		return count, err
	}
	return count, nil
}

// HandleStripeWebhook verifies the Stripe HMAC-SHA256 signature and applies billing updates idempotently.
func (s *Service) HandleStripeWebhook(timestamp string, payload []byte, sigHex string) (*StripeWebhookResult, error) {
	if !VerifyStripeSignature(s.stripeSecret, timestamp, payload, sigHex) {
		return nil, ErrInvalidSignature
	}
	var evt StripeWebhookEvent
	if err := json.Unmarshal(payload, &evt); err != nil {
		return nil, fmt.Errorf("%w: invalid stripe payload: %v", ErrValidation, err)
	}
	if evt.ID == "" || evt.TenantID == "" || evt.EntitlementID == "" {
		return nil, fmt.Errorf("%w: event id, tenant_id, and entitlement_id are required", ErrValidation)
	}

	result := &StripeWebhookResult{
		EventID:    evt.ID,
		EventType:  evt.Type,
		CloudEvent: CloudEventType,
	}

	var updated Entitlement
	var didUpdate bool
	err := s.db.Update(func(tx *bbolt.Tx) error {
		sb := tx.Bucket([]byte(bucketStripeEvents))
		if sb.Get([]byte(evt.ID)) != nil {
			result.Deduplicated = true
			return nil
		}
		eb := tx.Bucket([]byte(bucketEntitlements))
		eKey := []byte(entitlementKey(evt.TenantID, evt.EntitlementID))
		raw := eb.Get(eKey)
		if raw == nil {
			return ErrNotFound
		}
		if err := json.Unmarshal(raw, &updated); err != nil {
			return err
		}
		if updated.DeletedAt != nil || updated.Status == "deleted" {
			return ErrDeleted
		}
		if evt.PlanTier != "" {
			defaults, ok := planDefaults[evt.PlanTier]
			if !ok {
				return fmt.Errorf("%w: invalid plan_tier", ErrValidation)
			}
			updated.PlanTier = evt.PlanTier
			updated.SeatLimit = defaults.SeatLimit
			updated.BandwidthGBLimit = defaults.BandwidthGBLimit
		}
		if evt.Status != "" {
			switch evt.Status {
			case "active", "past_due", "suspended":
				updated.Status = evt.Status
			default:
				return fmt.Errorf("%w: invalid status", ErrValidation)
			}
		}
		if evt.StripeCustomerID != "" {
			updated.StripeCustomerID = evt.StripeCustomerID
		}
		updated.Version++
		updated.UpdatedAt = s.nowFn().UTC()

		buf, err := json.Marshal(&updated)
		if err != nil {
			return err
		}
		if err := eb.Put(eKey, buf); err != nil {
			return err
		}
		if err := sb.Put([]byte(evt.ID), []byte(s.nowFn().UTC().Format(time.RFC3339Nano))); err != nil {
			return err
		}
		didUpdate = true
		return nil
	})
	if err != nil {
		return nil, err
	}
	if didUpdate {
		s.cacheSet(&updated)
		result.Entitlement = &updated
	}
	return result, nil
}

// SyncOWN14 syncs tenant usage metering telemetry to OWN-14 via resilienthttp.Client.
// When OWN-14 is unavailable, it returns a graceful degraded result with OWN14_PROVIDER_UNAVAILABLE.
func (s *Service) SyncOWN14(ctx context.Context, tenantID string) (*SyncResult, error) {
	now := s.nowFn().UTC()
	entries := make([]UsageEntry, 0)
	err := s.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket([]byte(bucketUsageLedger)).ForEach(func(_, v []byte) error {
			var e UsageEntry
			if err := json.Unmarshal(v, &e); err != nil {
				return err
			}
			if e.TenantID == tenantID {
				entries = append(entries, e)
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}

	if s.own14Endpoint == "" {
		return &SyncResult{
			TenantID:       tenantID,
			Status:         "degraded",
			Degraded:       true,
			ErrorCode:      ProviderUnavailable,
			SyncedEntries:  0,
			CloudEventType: CloudEventType,
			SyncedAt:       now,
		}, nil
	}

	body, err := json.Marshal(map[string]any{
		"tenant_id":        tenantID,
		"cloud_event_type": CloudEventType,
		"entries":          entries,
		"synced_at":        now,
	})
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.own14Endpoint, bytes.NewReader(body))
	if err != nil {
		return &SyncResult{
			TenantID:       tenantID,
			Status:         "degraded",
			Degraded:       true,
			ErrorCode:      ProviderUnavailable,
			SyncedEntries:  0,
			CloudEventType: CloudEventType,
			SyncedAt:       now,
		}, nil
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.httpClient.Do(ctx, tenantID, req)
	if err != nil {
		return &SyncResult{
			TenantID:       tenantID,
			Status:         "degraded",
			Degraded:       true,
			ErrorCode:      ProviderUnavailable,
			SyncedEntries:  0,
			CloudEventType: CloudEventType,
			SyncedAt:       now,
		}, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return &SyncResult{
			TenantID:       tenantID,
			Status:         "degraded",
			Degraded:       true,
			ErrorCode:      ProviderUnavailable,
			SyncedEntries:  0,
			CloudEventType: CloudEventType,
			SyncedAt:       now,
		}, nil
	}

	return &SyncResult{
		TenantID:       tenantID,
		Status:         "synced",
		Degraded:       false,
		SyncedEntries:  len(entries),
		CloudEventType: CloudEventType,
		SyncedAt:       now,
	}, nil
}

// RegisterRoutes mounts both canonical and alias routes on mux.
func (s *Service) RegisterRoutes(mux *http.ServeMux) {
	roles := []string{"admin", "operator", "viewer", "user"}
	for _, base := range []string{CanonicalRoute, AliasRoute} {
		mux.Handle(base+"/entitlements", s.authGuard.Middleware(roles, http.HandlerFunc(s.handleEntitlements)))
		mux.Handle(base+"/entitlements/", s.authGuard.Middleware(roles, http.HandlerFunc(s.handleEntitlementByID)))
		mux.Handle(base+"/usage", s.authGuard.Middleware(roles, http.HandlerFunc(s.handleUsage)))
		mux.Handle(base+"/sync", s.authGuard.Middleware(roles, http.HandlerFunc(s.handleSync)))
		mux.Handle(base+"/webhook/stripe", http.HandlerFunc(s.handleStripeWebhookHTTP))
	}
}

func setNoStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	setNoStore(w)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func extractEntitlementID(path string) string {
	for _, base := range []string{CanonicalRoute + "/entitlements/", AliasRoute + "/entitlements/"} {
		if strings.HasPrefix(path, base) {
			return strings.Trim(strings.TrimPrefix(path, base), "/")
		}
	}
	return ""
}

func (s *Service) handleEntitlements(w http.ResponseWriter, r *http.Request) {
	setNoStore(w)
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}
	if allowed, _ := s.limiter.Allow(p.TenantID); !allowed {
		auth.WriteJSONError(w, http.StatusTooManyRequests, "RATE_LIMITED", "too many requests for tenant")
		return
	}

	switch r.Method {
	case http.MethodGet:
		items, err := s.ListEntitlements(r.Context(), p.TenantID)
		if err != nil {
			auth.WriteJSONError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"entitlements": items})

	case http.MethodPost:
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", "failed to read request body")
			return
		}
		idemKey := r.Header.Get("Idempotency-Key")
		if idemKey != "" {
			if rec, found, err := s.idemStore.Lookup(p.TenantID, "f20:billing", idemKey, body); err != nil {
				if errors.Is(err, idempotency.ErrConflict) {
					auth.WriteJSONError(w, http.StatusConflict, "IDEMPOTENCY_CONFLICT", err.Error())
					return
				}
				auth.WriteJSONError(w, http.StatusInternalServerError, "IDEMPOTENCY_ERROR", err.Error())
				return
			} else if found {
				setNoStore(w)
				w.WriteHeader(rec.StatusCode)
				_, _ = w.Write(rec.ResponseBody)
				return
			}
		}

		var req CreateEntitlementRequest
		if err := json.Unmarshal(body, &req); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "invalid request JSON")
			return
		}
		ent, err := s.CreateEntitlement(r.Context(), p.TenantID, req)
		if err != nil {
			s.writeServiceError(w, err)
			return
		}
		respBytes, _ := json.Marshal(ent)
		if idemKey != "" {
			_ = s.idemStore.Save(p.TenantID, "f20:billing", idemKey, body, http.StatusCreated, respBytes, idempotency.DefaultTTL)
		}
		setNoStore(w)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(respBytes)

	default:
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
	}
}

func (s *Service) handleEntitlementByID(w http.ResponseWriter, r *http.Request) {
	setNoStore(w)
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}
	if allowed, _ := s.limiter.Allow(p.TenantID); !allowed {
		auth.WriteJSONError(w, http.StatusTooManyRequests, "RATE_LIMITED", "too many requests for tenant")
		return
	}
	entID := extractEntitlementID(r.URL.Path)
	if entID == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_ID", "entitlement_id is required")
		return
	}

	switch r.Method {
	case http.MethodGet:
		ent, err := s.GetEntitlement(r.Context(), p.TenantID, entID)
		if err != nil {
			s.writeServiceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, ent)

	case http.MethodPut, http.MethodPatch:
		var req UpdateEntitlementRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "invalid request JSON")
			return
		}
		ent, err := s.UpdateEntitlement(r.Context(), p.TenantID, entID, req)
		if err != nil {
			s.writeServiceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, ent)

	case http.MethodDelete:
		var req struct {
			Version int `json:"version"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "version is required in request body")
			return
		}
		ent, err := s.DeleteEntitlement(r.Context(), p.TenantID, entID, req.Version)
		if err != nil {
			s.writeServiceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, ent)

	default:
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
	}
}

func (s *Service) handleUsage(w http.ResponseWriter, r *http.Request) {
	setNoStore(w)
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}
	if allowed, _ := s.limiter.Allow(p.TenantID); !allowed {
		auth.WriteJSONError(w, http.StatusTooManyRequests, "RATE_LIMITED", "too many requests for tenant")
		return
	}

	switch r.Method {
	case http.MethodPost:
		var req RecordUsageRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "invalid request JSON")
			return
		}
		entry, err := s.RecordUsage(r.Context(), p.TenantID, req)
		if err != nil {
			s.writeServiceError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, entry)

	case http.MethodGet:
		q := r.URL.Query()
		startStr := q.Get("window_start")
		endStr := q.Get("window_end")
		var start, end time.Time
		var err error
		if startStr != "" {
			start, err = time.Parse(time.RFC3339, startStr)
			if err != nil {
				auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_WINDOW", "invalid window_start")
				return
			}
		} else {
			start = s.nowFn().UTC().Add(-24 * time.Hour)
		}
		if endStr != "" {
			end, err = time.Parse(time.RFC3339, endStr)
			if err != nil {
				auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_WINDOW", "invalid window_end")
				return
			}
		} else {
			end = s.nowFn().UTC()
		}
		agg, err := s.AggregateUsage(p.TenantID, q.Get("entitlement_id"), start, end)
		if err != nil {
			s.writeServiceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, agg)

	default:
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
	}
}

func (s *Service) handleStripeWebhookHTTP(w http.ResponseWriter, r *http.Request) {
	setNoStore(w)
	if r.Method != http.MethodPost {
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		return
	}
	payload, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", "failed to read webhook payload")
		return
	}
	timestamp := r.Header.Get("X-Stripe-Timestamp")
	sigHex := r.Header.Get("X-Stripe-Signature")
	res, err := s.HandleStripeWebhook(timestamp, payload, sigHex)
	if err != nil {
		if errors.Is(err, ErrInvalidSignature) {
			auth.WriteJSONError(w, http.StatusUnauthorized, "INVALID_SIGNATURE", err.Error())
			return
		}
		s.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Service) handleSync(w http.ResponseWriter, r *http.Request) {
	setNoStore(w)
	if r.Method != http.MethodPost {
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		return
	}
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}
	if allowed, _ := s.limiter.Allow(p.TenantID); !allowed {
		auth.WriteJSONError(w, http.StatusTooManyRequests, "RATE_LIMITED", "too many requests for tenant")
		return
	}
	res, err := s.SyncOWN14(r.Context(), p.TenantID)
	if err != nil {
		s.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Service) writeServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrNotFound):
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
	case errors.Is(err, ErrConflict):
		auth.WriteJSONError(w, http.StatusConflict, "VERSION_CONFLICT", err.Error())
	case errors.Is(err, ErrDeleted):
		auth.WriteJSONError(w, http.StatusConflict, "ENTITLEMENT_DELETED", err.Error())
	case errors.Is(err, ErrValidation):
		auth.WriteJSONError(w, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
	default:
		auth.WriteJSONError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
	}
}

func mustDeriveKey(master []byte, purpose string) []byte {
	k, err := vcrypto.DerivePurposeKey(master, purpose)
	if err != nil {
		panic(err)
	}
	return k
}
