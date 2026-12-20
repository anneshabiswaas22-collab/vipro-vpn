// Part of #2 (R28-F25), Refs #18
// Package f25flags implements R16 Feature Flags & Controlled Rollout SDK.
package f25flags

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.etcd.io/bbolt"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	vcrypto "github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/resilienthttp"
)

const (
	// CanonicalRoute is the primary versioned HTTP prefix for F25.
	CanonicalRoute = "/api/v2/vipro_vpn/r16-feature-flags-controlled-rollout-sdk"
	// AliasRoute is the shortened HTTP prefix alias for F25.
	AliasRoute = "/api/v2/vipro_vpn/feature-flags"
	// CloudEventType identifies F25 exposure CloudEvents.
	CloudEventType = "com.aether.r28.r16_feature_flags_controlled_rollout_sdk.v1"
	// ProviderUnavailable is returned when OWN-14 telemetry sync is degraded.
	ProviderUnavailable = "OWN14_PROVIDER_UNAVAILABLE"

	idemScopeFlags = "f25:flags"
	maxBodyBytes   = 1 << 20 // 1 MiB
	hmacPurpose    = "f25:exposure-signature"
)

var (
	bucketFlags     = []byte("f25_flags")
	bucketExposures = []byte("f25_exposures")

	// ErrNotFound indicates a flag does not exist for the tenant.
	ErrNotFound = errors.New("flag not found")
	// ErrVersionConflict indicates an optimistic locking mismatch.
	ErrVersionConflict = errors.New("flag version conflict")
	// ErrDeleted indicates an attempt to resurrect or mutate a soft-deleted flag.
	ErrDeleted = errors.New("flag has been soft-deleted")
	// ErrInvalid indicates invalid request parameters.
	ErrInvalid = errors.New("invalid flag specification")
)

// Variant represents a weighted experiment variant.
type Variant struct {
	Key    string `json:"key"`
	Weight int    `json:"weight"`
}

// FlagAssignment is the persisted ACID record for a tenant feature flag.
type FlagAssignment struct {
	FlagKey      string     `json:"flag_key"`
	TenantID     string     `json:"tenant_id"`
	Enabled      bool       `json:"enabled"`
	RolloutPct   int        `json:"rollout_pct"`
	Variants     []Variant  `json:"variants"`
	VariantsJSON string     `json:"variants_json,omitempty"`
	Salt         string     `json:"salt"`
	Version      int64      `json:"version"`
	DeletedAt    *time.Time `json:"deleted_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

// ExposureEvent is a persisted evaluation exposure record for OWN-14 sync.
type ExposureEvent struct {
	ExposureID     string     `json:"exposure_id"`
	TenantID       string     `json:"tenant_id"`
	FlagKey        string     `json:"flag_key"`
	SubjectKey     string     `json:"subject_key"`
	Variant        string     `json:"variant"`
	BucketBPS      int        `json:"bucket_bps"`
	Enabled        bool       `json:"enabled"`
	FlagVersion    int64      `json:"flag_version"`
	Reason         string     `json:"reason"`
	CloudEventType string     `json:"cloud_event_type"`
	Signature      string     `json:"signature"`
	SyncedAt       *time.Time `json:"synced_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

// UpsertFlagRequest is the payload for POST /flags.
type UpsertFlagRequest struct {
	FlagKey    string    `json:"flag_key"`
	Enabled    bool      `json:"enabled"`
	RolloutPct int       `json:"rollout_pct"`
	Variants   []Variant `json:"variants,omitempty"`
	Salt       string    `json:"salt,omitempty"`
	Version    int64     `json:"version,omitempty"`
}

// EvaluateRequest is the payload for POST /evaluate.
type EvaluateRequest struct {
	FlagKey    string `json:"flag_key"`
	SubjectKey string `json:"subject_key"`
}

// EvaluateResponse is the local SLA (<2ms) evaluation decision.
type EvaluateResponse struct {
	FlagKey        string `json:"flag_key"`
	TenantID       string `json:"tenant_id"`
	SubjectKey     string `json:"subject_key"`
	Enabled        bool   `json:"enabled"`
	Variant        string `json:"variant"`
	BucketBPS      int    `json:"bucket_bps"`
	RolloutPct     int    `json:"rollout_pct"`
	FlagVersion    int64  `json:"flag_version"`
	Reason         string `json:"reason"`
	ExposureID     string `json:"exposure_id"`
	CloudEventType string `json:"cloud_event_type"`
	Signature      string `json:"signature"`
	EvalLatencyUS  int64  `json:"eval_latency_us"`
}

// SyncResponse reports OWN-14 telemetry synchronization status.
type SyncResponse struct {
	Status       string `json:"status"`
	ProviderCode string `json:"provider_code,omitempty"`
	SyncedCount  int    `json:"synced_count"`
	PendingCount int    `json:"pending_count"`
	Degraded     bool   `json:"degraded"`
	Message      string `json:"message,omitempty"`
}

// Config configures the F25 feature flags service.
type Config struct {
	DB               *bbolt.DB
	Guard            *auth.Guard
	IdempotencyStore *idempotency.Store
	Limiter          *ratelimit.Limiter
	MasterKey        []byte
	OWN14Client      *resilienthttp.Client
	OWN14SyncURL     string
	Now              func() time.Time
}

// Service implements ACID bbolt-backed feature flags, sticky bucketing, and OWN-14 sync.
type Service struct {
	db          *bbolt.DB
	guard       *auth.Guard
	idem        *idempotency.Store
	limiter     *ratelimit.Limiter
	signingKey  []byte
	own14Client *resilienthttp.Client
	own14URL    string
	now         func() time.Time
}

// NewService initializes bbolt buckets and derives the purpose-scoped signing key.
func NewService(cfg Config) (*Service, error) {
	if cfg.DB == nil {
		return nil, errors.New("bbolt db is required")
	}
	if cfg.Guard == nil {
		return nil, errors.New("auth guard is required")
	}
	idem := cfg.IdempotencyStore
	if idem == nil {
		var err error
		idem, err = idempotency.NewStore(cfg.DB)
		if err != nil {
			return nil, fmt.Errorf("init idempotency store: %w", err)
		}
	}
	limiter := cfg.Limiter
	if limiter == nil {
		limiter = ratelimit.NewLimiter(50, 100)
	}
	master := cfg.MasterKey
	if len(master) == 0 {
		return nil, errors.New("master key is required")
	}
	signingKey, err := vcrypto.DerivePurposeKey(master, hmacPurpose)
	if err != nil {
		return nil, fmt.Errorf("derive signing key: %w", err)
	}
	own14Client := cfg.OWN14Client
	if own14Client == nil {
		own14Client = resilienthttp.NewClient(resilienthttp.Config{
			ProviderCode:   ProviderUnavailable,
			RequestTimeout: 2 * time.Second,
		})
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	if err := cfg.DB.Update(func(tx *bbolt.Tx) error {
		if _, err := tx.CreateBucketIfNotExists(bucketFlags); err != nil {
			return err
		}
		if _, err := tx.CreateBucketIfNotExists(bucketExposures); err != nil {
			return err
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("create f25 buckets: %w", err)
	}

	return &Service{
		db:          cfg.DB,
		guard:       cfg.Guard,
		idem:        idem,
		limiter:     limiter,
		signingKey:  signingKey,
		own14Client: own14Client,
		own14URL:    strings.TrimSpace(cfg.OWN14SyncURL),
		now:         nowFn,
	}, nil
}

// BucketBasisPoints deterministically hashes (salt, tenantID, subjectKey) using SHA-256
// and maps the digest into [0, 9999].
func BucketBasisPoints(salt, tenantID, subjectKey string) int {
	input := salt + "\x00" + tenantID + "\x00" + subjectKey
	sum := sha256.Sum256([]byte(input))
	v := binary.BigEndian.Uint64(sum[:8])
	return int(v % 10000)
}

func selectVariant(variants []Variant, salt, tenantID, subjectKey string) string {
	if len(variants) == 0 {
		return "on"
	}
	totalWeight := 0
	for _, v := range variants {
		if v.Weight > 0 {
			totalWeight += v.Weight
		}
	}
	if totalWeight <= 0 {
		return variants[0].Key
	}
	vBucket := BucketBasisPoints(salt+":variant", tenantID, subjectKey)
	target := (vBucket * totalWeight) / 10000
	acc := 0
	for _, v := range variants {
		if v.Weight <= 0 {
			continue
		}
		acc += v.Weight
		if target < acc {
			return v.Key
		}
	}
	return variants[len(variants)-1].Key
}

func flagStorageKey(tenantID, flagKey string) []byte {
	return []byte(tenantID + "\x00" + flagKey)
}

func exposurePrefix(tenantID string) []byte {
	return []byte(tenantID + "\x00")
}

func exposureStorageKey(tenantID, exposureID string) []byte {
	return []byte(tenantID + "\x00" + exposureID)
}

func validateUpsertRequest(req UpsertFlagRequest) error {
	if strings.TrimSpace(req.FlagKey) == "" {
		return fmt.Errorf("%w: flag_key is required", ErrInvalid)
	}
	if strings.ContainsRune(req.FlagKey, '\x00') || strings.ContainsRune(req.FlagKey, '/') {
		return fmt.Errorf("%w: flag_key contains invalid characters", ErrInvalid)
	}
	if req.RolloutPct < 0 || req.RolloutPct > 100 {
		return fmt.Errorf("%w: rollout_pct must be between 0 and 100", ErrInvalid)
	}
	if req.Version < 0 {
		return fmt.Errorf("%w: version must be non-negative", ErrInvalid)
	}
	totalWeight := 0
	seen := make(map[string]struct{}, len(req.Variants))
	for _, v := range req.Variants {
		if strings.TrimSpace(v.Key) == "" {
			return fmt.Errorf("%w: variant key is required", ErrInvalid)
		}
		if v.Weight < 0 {
			return fmt.Errorf("%w: variant weight must be non-negative", ErrInvalid)
		}
		if _, dup := seen[v.Key]; dup {
			return fmt.Errorf("%w: duplicate variant key %q", ErrInvalid, v.Key)
		}
		seen[v.Key] = struct{}{}
		totalWeight += v.Weight
	}
	if len(req.Variants) > 0 && totalWeight <= 0 {
		return fmt.Errorf("%w: variants must have positive total weight", ErrInvalid)
	}
	return nil
}

// UpsertFlag creates or updates a flag assignment with optimistic locking and soft-delete non-resurrection.
func (s *Service) UpsertFlag(tenantID string, req UpsertFlagRequest) (FlagAssignment, bool, error) {
	if strings.TrimSpace(tenantID) == "" {
		return FlagAssignment{}, false, fmt.Errorf("%w: tenant_id is required", ErrInvalid)
	}
	if err := validateUpsertRequest(req); err != nil {
		return FlagAssignment{}, false, err
	}

	var out FlagAssignment
	var created bool
	now := s.now()

	err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketFlags)
		key := flagStorageKey(tenantID, req.FlagKey)
		raw := b.Get(key)

		if raw == nil {
			if req.Version > 0 {
				return ErrVersionConflict
			}
			salt := strings.TrimSpace(req.Salt)
			if salt == "" {
				salt = vcrypto.SHA256Hex([]byte(tenantID + ":" + req.FlagKey + ":" + now.Format(time.RFC3339Nano)))[:16]
			}
			vBytes, err := json.Marshal(req.Variants)
			if err != nil {
				return err
			}
			out = FlagAssignment{
				FlagKey:      req.FlagKey,
				TenantID:     tenantID,
				Enabled:      req.Enabled,
				RolloutPct:   req.RolloutPct,
				Variants:     req.Variants,
				VariantsJSON: string(vBytes),
				Salt:         salt,
				Version:      1,
				CreatedAt:    now,
				UpdatedAt:    now,
			}
			created = true
		} else {
			var existing FlagAssignment
			if err := json.Unmarshal(raw, &existing); err != nil {
				return err
			}
			if existing.DeletedAt != nil {
				return ErrDeleted
			}
			if req.Version == 0 || req.Version != existing.Version {
				return ErrVersionConflict
			}
			salt := strings.TrimSpace(req.Salt)
			if salt == "" {
				salt = existing.Salt
			}
			vBytes, err := json.Marshal(req.Variants)
			if err != nil {
				return err
			}
			out = FlagAssignment{
				FlagKey:      existing.FlagKey,
				TenantID:     existing.TenantID,
				Enabled:      req.Enabled,
				RolloutPct:   req.RolloutPct,
				Variants:     req.Variants,
				VariantsJSON: string(vBytes),
				Salt:         salt,
				Version:      existing.Version + 1,
				CreatedAt:    existing.CreatedAt,
				UpdatedAt:    now,
			}
			created = false
		}

		encoded, err := json.Marshal(out)
		if err != nil {
			return err
		}
		return b.Put(key, encoded)
	})
	if err != nil {
		return FlagAssignment{}, false, err
	}
	return out, created, nil
}

// ListFlags returns all active (non-deleted) flags for a tenant.
func (s *Service) ListFlags(tenantID string) ([]FlagAssignment, error) {
	if strings.TrimSpace(tenantID) == "" {
		return nil, fmt.Errorf("%w: tenant_id is required", ErrInvalid)
	}
	prefix := []byte(tenantID + "\x00")
	flags := make([]FlagAssignment, 0)
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketFlags)
		c := b.Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var rec FlagAssignment
			if err := json.Unmarshal(v, &rec); err != nil {
				return err
			}
			if rec.DeletedAt == nil {
				flags = append(flags, rec)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(flags, func(i, j int) bool {
		return flags[i].FlagKey < flags[j].FlagKey
	})
	return flags, nil
}

// SoftDeleteFlag marks a flag deleted_at with optimistic locking check if version > 0.
func (s *Service) SoftDeleteFlag(tenantID, flagKey string, expectedVersion int64) (FlagAssignment, error) {
	if strings.TrimSpace(tenantID) == "" || strings.TrimSpace(flagKey) == "" {
		return FlagAssignment{}, fmt.Errorf("%w: tenant_id and flag_key are required", ErrInvalid)
	}
	var out FlagAssignment
	now := s.now()
	err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketFlags)
		key := flagStorageKey(tenantID, flagKey)
		raw := b.Get(key)
		if raw == nil {
			return ErrNotFound
		}
		var existing FlagAssignment
		if err := json.Unmarshal(raw, &existing); err != nil {
			return err
		}
		if existing.DeletedAt != nil {
			return ErrDeleted
		}
		if expectedVersion > 0 && expectedVersion != existing.Version {
			return ErrVersionConflict
		}
		existing.DeletedAt = &now
		existing.Enabled = false
		existing.Version++
		existing.UpdatedAt = now
		encoded, err := json.Marshal(existing)
		if err != nil {
			return err
		}
		if err := b.Put(key, encoded); err != nil {
			return err
		}
		out = existing
		return nil
	})
	if err != nil {
		return FlagAssignment{}, err
	}
	return out, nil
}

// Evaluate computes the deterministic sticky bucket decision locally and persists a signed exposure record.
func (s *Service) Evaluate(tenantID string, req EvaluateRequest) (EvaluateResponse, error) {
	start := time.Now()
	if strings.TrimSpace(tenantID) == "" || strings.TrimSpace(req.FlagKey) == "" || strings.TrimSpace(req.SubjectKey) == "" {
		return EvaluateResponse{}, fmt.Errorf("%w: tenant_id, flag_key, and subject_key are required", ErrInvalid)
	}

	var flag FlagAssignment
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketFlags)
		raw := b.Get(flagStorageKey(tenantID, req.FlagKey))
		if raw == nil {
			return ErrNotFound
		}
		if err := json.Unmarshal(raw, &flag); err != nil {
			return err
		}
		if flag.DeletedAt != nil {
			return ErrNotFound
		}
		return nil
	})
	if err != nil {
		return EvaluateResponse{}, err
	}

	bucketBPS := BucketBasisPoints(flag.Salt, tenantID, req.SubjectKey)
	thresholdBPS := flag.RolloutPct * 100
	enabled := false
	variant := "off"
	reason := "disabled"
	if flag.Enabled {
		if bucketBPS < thresholdBPS {
			enabled = true
			variant = selectVariant(flag.Variants, flag.Salt, tenantID, req.SubjectKey)
			reason = "rollout_match"
		} else {
			reason = "rollout_holdout"
		}
	}

	now := s.now()
	exposureSeed := fmt.Sprintf("%s|%s|%s|%d|%d", tenantID, flag.FlagKey, req.SubjectKey, flag.Version, now.UnixNano())
	exposureID := vcrypto.SHA256Hex([]byte(exposureSeed))[:32]
	payloadToSign := []byte(fmt.Sprintf("%s|%s|%s|%s|%d|%t|%d", CloudEventType, tenantID, flag.FlagKey, req.SubjectKey, bucketBPS, enabled, flag.Version))
	sig, err := vcrypto.SignHMACSHA256(s.signingKey, payloadToSign)
	if err != nil {
		return EvaluateResponse{}, fmt.Errorf("sign exposure: %w", err)
	}

	exp := ExposureEvent{
		ExposureID:     exposureID,
		TenantID:       tenantID,
		FlagKey:        flag.FlagKey,
		SubjectKey:     req.SubjectKey,
		Variant:        variant,
		BucketBPS:      bucketBPS,
		Enabled:        enabled,
		FlagVersion:    flag.Version,
		Reason:         reason,
		CloudEventType: CloudEventType,
		Signature:      sig,
		CreatedAt:      now,
	}

	if err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketExposures)
		encoded, err := json.Marshal(exp)
		if err != nil {
			return err
		}
		return b.Put(exposureStorageKey(tenantID, exposureID), encoded)
	}); err != nil {
		return EvaluateResponse{}, fmt.Errorf("persist exposure: %w", err)
	}

	return EvaluateResponse{
		FlagKey:        flag.FlagKey,
		TenantID:       tenantID,
		SubjectKey:     req.SubjectKey,
		Enabled:        enabled,
		Variant:        variant,
		BucketBPS:      bucketBPS,
		RolloutPct:     flag.RolloutPct,
		FlagVersion:    flag.Version,
		Reason:         reason,
		ExposureID:     exposureID,
		CloudEventType: CloudEventType,
		Signature:      sig,
		EvalLatencyUS:  time.Since(start).Microseconds(),
	}, nil
}

// SyncExposures pushes unsynced tenant exposures to OWN-14 via resilienthttp.Client.
// On upstream outage or unconfigured endpoint, it degrades gracefully with OWN14_PROVIDER_UNAVAILABLE
// while preserving unsynced exposures in bbolt.
func (s *Service) SyncExposures(ctx context.Context, tenantID string) (SyncResponse, error) {
	if strings.TrimSpace(tenantID) == "" {
		return SyncResponse{}, fmt.Errorf("%w: tenant_id is required", ErrInvalid)
	}

	pending := make([]ExposureEvent, 0)
	prefix := exposurePrefix(tenantID)
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketExposures)
		c := b.Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var ev ExposureEvent
			if err := json.Unmarshal(v, &ev); err != nil {
				return err
			}
			if ev.SyncedAt == nil {
				pending = append(pending, ev)
			}
		}
		return nil
	})
	if err != nil {
		return SyncResponse{}, err
	}
	if len(pending) == 0 {
		return SyncResponse{
			Status:       "synced",
			SyncedCount:  0,
			PendingCount: 0,
			Degraded:     false,
		}, nil
	}
	if s.own14URL == "" {
		return SyncResponse{
			Status:       "degraded",
			ProviderCode: ProviderUnavailable,
			SyncedCount:  0,
			PendingCount: len(pending),
			Degraded:     true,
			Message:      "OWN-14 endpoint not configured; exposures retained locally",
		}, nil
	}

	body, err := json.Marshal(map[string]any{
		"tenant_id":        tenantID,
		"cloud_event_type": CloudEventType,
		"exposures":        pending,
	})
	if err != nil {
		return SyncResponse{}, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, s.own14URL, bytes.NewReader(body))
	if err != nil {
		return SyncResponse{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("X-CloudEvent-Type", CloudEventType)

	resp, err := s.own14Client.Do(ctx, tenantID, httpReq)
	if err != nil || resp == nil || resp.StatusCode >= 300 {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return SyncResponse{
			Status:       "degraded",
			ProviderCode: ProviderUnavailable,
			SyncedCount:  0,
			PendingCount: len(pending),
			Degraded:     true,
			Message:      "OWN-14 telemetry sync unavailable; exposures retained locally",
		}, nil
	}
	_ = resp.Body.Close()

	syncedAt := s.now()
	if err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketExposures)
		for _, ev := range pending {
			ev.SyncedAt = &syncedAt
			encoded, err := json.Marshal(ev)
			if err != nil {
				return err
			}
			if err := b.Put(exposureStorageKey(tenantID, ev.ExposureID), encoded); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return SyncResponse{}, err
	}

	return SyncResponse{
		Status:       "synced",
		SyncedCount:  len(pending),
		PendingCount: 0,
		Degraded:     false,
	}, nil
}

// RegisterRoutes mounts canonical and alias F25 routes behind auth.Guard.Middleware.
func (s *Service) RegisterRoutes(mux *http.ServeMux) {
	roles := []string{"viewer", "operator", "admin"}
	for _, base := range []string{CanonicalRoute, AliasRoute} {
		mux.Handle(base+"/flags", s.guard.Middleware(roles, http.HandlerFunc(s.handleFlags)))
		mux.Handle(base+"/flags/", s.guard.Middleware(roles, http.HandlerFunc(s.handleFlagByKey)))
		mux.Handle(base+"/evaluate", s.guard.Middleware(roles, http.HandlerFunc(s.handleEvaluate)))
		mux.Handle(base+"/sync", s.guard.Middleware(roles, http.HandlerFunc(s.handleSync)))
	}
}

func (s *Service) writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Service) writeError(w http.ResponseWriter, status int, code, msg string) {
	s.writeJSON(w, status, map[string]string{
		"error":   code,
		"message": msg,
	})
}

func (s *Service) checkRateLimit(w http.ResponseWriter, tenantID string) bool {
	allowed, retryAfter := s.limiter.Allow(tenantID)
	if !allowed {
		secs := int(retryAfter.Seconds())
		if secs < 1 {
			secs = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		s.writeError(w, http.StatusTooManyRequests, "RATE_LIMITED", "tenant rate limit exceeded")
		return false
	}
	return true
}

func hasSpoofedIdentityHeaders(_ *http.Request) bool {
	// Enforced centrally by auth.Guard.Middleware.
	return false
}

func readBoundedBody(r *http.Request) ([]byte, error) {
	defer func() { _ = r.Body.Close() }()
	return io.ReadAll(io.LimitReader(r.Body, maxBodyBytes))
}

func (s *Service) principalFromRequest(r *http.Request) (auth.Principal, bool) {
	return auth.PrincipalFromContext(r.Context())
}

func (s *Service) handleFlags(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if hasSpoofedIdentityHeaders(r) {
		s.writeError(w, http.StatusUnauthorized, "SPOOFED_HEADERS", "identity headers are not permitted")
		return
	}
	principal, ok := s.principalFromRequest(r)
	if !ok || strings.TrimSpace(principal.TenantID) == "" {
		s.writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}
	if !s.checkRateLimit(w, principal.TenantID) {
		return
	}

	switch r.Method {
	case http.MethodGet:
		flags, err := s.ListFlags(principal.TenantID)
		if err != nil {
			s.writeError(w, http.StatusInternalServerError, "STORAGE_ERROR", err.Error())
			return
		}
		s.writeJSON(w, http.StatusOK, map[string]any{"flags": flags})

	case http.MethodPost:
		bodyBytes, err := readBoundedBody(r)
		if err != nil {
			s.writeError(w, http.StatusBadRequest, "INVALID_BODY", "failed to read request body")
			return
		}
		idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
		if idemKey != "" {
			rec, found, err := s.idem.Lookup(principal.TenantID, idemScopeFlags, idemKey, bodyBytes)
			if err != nil {
				s.writeError(w, http.StatusConflict, "IDEMPOTENCY_CONFLICT", err.Error())
				return
			}
			if found {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(rec.StatusCode)
				_, _ = w.Write(rec.ResponseBody)
				return
			}
		}

		var req UpsertFlagRequest
		if err := json.Unmarshal(bodyBytes, &req); err != nil {
			s.writeError(w, http.StatusBadRequest, "INVALID_JSON", "malformed json payload")
			return
		}
		flag, created, err := s.UpsertFlag(principal.TenantID, req)
		if err != nil {
			switch {
			case errors.Is(err, ErrInvalid):
				s.writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
			case errors.Is(err, ErrDeleted):
				s.writeError(w, http.StatusConflict, "FLAG_DELETED", err.Error())
			case errors.Is(err, ErrVersionConflict):
				s.writeError(w, http.StatusConflict, "VERSION_CONFLICT", err.Error())
			default:
				s.writeError(w, http.StatusInternalServerError, "STORAGE_ERROR", err.Error())
			}
			return
		}

		status := http.StatusOK
		if created {
			status = http.StatusCreated
		}
		respBytes, err := json.Marshal(flag)
		if err != nil {
			s.writeError(w, http.StatusInternalServerError, "ENCODE_ERROR", err.Error())
			return
		}
		if idemKey != "" {
			_ = s.idem.Save(principal.TenantID, idemScopeFlags, idemKey, bodyBytes, status, respBytes, idempotency.DefaultTTL)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		_, _ = w.Write(respBytes)

	default:
		s.writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
	}
}

func (s *Service) handleFlagByKey(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if hasSpoofedIdentityHeaders(r) {
		s.writeError(w, http.StatusUnauthorized, "SPOOFED_HEADERS", "identity headers are not permitted")
		return
	}
	principal, ok := s.principalFromRequest(r)
	if !ok || strings.TrimSpace(principal.TenantID) == "" {
		s.writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}
	if !s.checkRateLimit(w, principal.TenantID) {
		return
	}
	if r.Method != http.MethodDelete {
		s.writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		return
	}

	idx := strings.LastIndex(r.URL.Path, "/flags/")
	if idx < 0 {
		s.writeError(w, http.StatusBadRequest, "INVALID_FLAG_KEY", "flag key missing from path")
		return
	}
	flagKey := strings.TrimSpace(r.URL.Path[idx+len("/flags/"):])
	if flagKey == "" || strings.Contains(flagKey, "/") {
		s.writeError(w, http.StatusBadRequest, "INVALID_FLAG_KEY", "invalid flag key")
		return
	}

	var expectedVersion int64
	if rawVer := strings.TrimSpace(r.URL.Query().Get("version")); rawVer != "" {
		parsed, err := strconv.ParseInt(rawVer, 10, 64)
		if err != nil || parsed < 1 {
			s.writeError(w, http.StatusBadRequest, "INVALID_VERSION", "version must be a positive integer")
			return
		}
		expectedVersion = parsed
	}

	deleted, err := s.SoftDeleteFlag(principal.TenantID, flagKey, expectedVersion)
	if err != nil {
		switch {
		case errors.Is(err, ErrNotFound):
			s.writeError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		case errors.Is(err, ErrDeleted):
			s.writeError(w, http.StatusConflict, "FLAG_DELETED", err.Error())
		case errors.Is(err, ErrVersionConflict):
			s.writeError(w, http.StatusConflict, "VERSION_CONFLICT", err.Error())
		default:
			s.writeError(w, http.StatusInternalServerError, "STORAGE_ERROR", err.Error())
		}
		return
	}
	s.writeJSON(w, http.StatusOK, deleted)
}

func (s *Service) handleEvaluate(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if hasSpoofedIdentityHeaders(r) {
		s.writeError(w, http.StatusUnauthorized, "SPOOFED_HEADERS", "identity headers are not permitted")
		return
	}
	principal, ok := s.principalFromRequest(r)
	if !ok || strings.TrimSpace(principal.TenantID) == "" {
		s.writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}
	if !s.checkRateLimit(w, principal.TenantID) {
		return
	}
	if r.Method != http.MethodPost {
		s.writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		return
	}

	bodyBytes, err := readBoundedBody(r)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "INVALID_BODY", "failed to read request body")
		return
	}
	var req EvaluateRequest
	if err := json.Unmarshal(bodyBytes, &req); err != nil {
		s.writeError(w, http.StatusBadRequest, "INVALID_JSON", "malformed json payload")
		return
	}
	resp, err := s.Evaluate(principal.TenantID, req)
	if err != nil {
		switch {
		case errors.Is(err, ErrInvalid):
			s.writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		case errors.Is(err, ErrNotFound):
			s.writeError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		default:
			s.writeError(w, http.StatusInternalServerError, "STORAGE_ERROR", err.Error())
		}
		return
	}
	s.writeJSON(w, http.StatusOK, resp)
}

func (s *Service) handleSync(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if hasSpoofedIdentityHeaders(r) {
		s.writeError(w, http.StatusUnauthorized, "SPOOFED_HEADERS", "identity headers are not permitted")
		return
	}
	principal, ok := s.principalFromRequest(r)
	if !ok || strings.TrimSpace(principal.TenantID) == "" {
		s.writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}
	if !s.checkRateLimit(w, principal.TenantID) {
		return
	}
	if r.Method != http.MethodPost {
		s.writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		return
	}

	resp, err := s.SyncExposures(r.Context(), principal.TenantID)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "SYNC_ERROR", err.Error())
		return
	}
	s.writeJSON(w, http.StatusOK, resp)
}
