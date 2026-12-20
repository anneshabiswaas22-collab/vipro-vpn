package f36_multi_region

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"go.etcd.io/bbolt"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/resilienthttp"
)

const (
	FeatureCode                = "R28-F36"
	Tier                       = "Core-Unique"
	ServiceScope               = "internal.core.v1"
	CloudEventType             = "com.aether.r28.active_active_multi_region_geo_replication.v1"
	CanonicalRoute             = "/api/v2/vipro_vpn/active-active-multi-region-geo-replication"
	AliasRoute                 = "/api/v2/infra/multi-region"
	ProviderCode               = "CORE36"
	ErrCodeProviderUnavailable = "CORE36_PROVIDER_UNAVAILABLE"

	QuorumHealthy  = "healthy"
	QuorumDraining = "draining"
	QuorumFailover = "failover"

	maxRequestBodyBytes = 1 << 20
)

var (
	shardsBucket = []byte("f36_regional_shards")
	eventsBucket = []byte("f36_failover_events")
	regionRegexp = regexp.MustCompile(`^[a-z]{2}(?:-[a-z]+)+-\d+$`)

	readRoles  = []string{"admin", "operator", "viewer", "reader"}
	writeRoles = []string{"admin", "operator"}
)

var (
	errNotFound          = errors.New("shard not found")
	errVersionConflict   = errors.New("optimistic locking version conflict")
	errShardTombstoned   = errors.New("shard is soft-deleted and cannot be resurrected")
	errInvalidTransition = errors.New("invalid shard request")
)

type Config struct {
	DB                   *bbolt.DB
	Guard                *auth.Guard
	HMACKey              []byte
	Idempotency          *idempotency.Store
	Limiter              *ratelimit.Limiter
	HTTPClient           *resilienthttp.Client
	AllowLoopbackForTest bool
	Now                  func() time.Time
}

type Service struct {
	db                   *bbolt.DB
	guard                *auth.Guard
	hmacKey              []byte
	idem                 *idempotency.Store
	limiter              *ratelimit.Limiter
	client               *resilienthttp.Client
	allowLoopbackForTest bool
	now                  func() time.Time
	seq                  atomic.Uint64
}

type RegionalShard struct {
	ID                   string           `json:"id"`
	TenantID             string           `json:"tenant_id"`
	HomeRegion           string           `json:"home_region"`
	ReplicaRegions       []string         `json:"replica_regions"`
	GeoDNSRecord         string           `json:"geo_dns_record"`
	ReplicationLagMS     int64            `json:"replication_lag_ms"`
	QuorumState          string           `json:"quorum_state"`
	PeerProbeURL         string           `json:"peer_probe_url,omitempty"`
	DegradedFallbackUsed bool             `json:"degraded_fallback_used"`
	LastProbeCode        string           `json:"last_probe_code,omitempty"`
	LastProbeAt          *time.Time       `json:"last_probe_at,omitempty"`
	SnapshotDigest       string           `json:"snapshot_digest"`
	SnapshotSignature    string           `json:"snapshot_signature"`
	Snapshot             *RoutingSnapshot `json:"snapshot,omitempty"`
	Version              int              `json:"version"`
	CreatedBy            string           `json:"created_by"`
	UpdatedBy            string           `json:"updated_by"`
	CreatedAt            time.Time        `json:"created_at"`
	UpdatedAt            time.Time        `json:"updated_at"`
	DeletedAt            *time.Time       `json:"deleted_at,omitempty"`
	DeletedBy            string           `json:"deleted_by,omitempty"`
}

type RoutingSnapshot struct {
	ShardID              string    `json:"shard_id"`
	TenantID             string    `json:"tenant_id"`
	HomeRegion           string    `json:"home_region"`
	ReplicaRegions       []string  `json:"replica_regions"`
	GeoDNSRecord         string    `json:"geo_dns_record"`
	ReplicationLagMS     int64     `json:"replication_lag_ms"`
	QuorumState          string    `json:"quorum_state"`
	DegradedFallbackUsed bool      `json:"degraded_fallback_used"`
	Version              int       `json:"version"`
	IssuedAt             time.Time `json:"issued_at"`
	Digest               string    `json:"digest,omitempty"`
	Signature            string    `json:"signature,omitempty"`
}

type FailoverEvent struct {
	EventID              string    `json:"event_id"`
	ShardID              string    `json:"shard_id"`
	TenantID             string    `json:"tenant_id"`
	EventType            string    `json:"event_type"`
	Action               string    `json:"action"`
	FromRegion           string    `json:"from_region,omitempty"`
	ToRegion             string    `json:"to_region,omitempty"`
	FromQuorumState      string    `json:"from_quorum_state,omitempty"`
	ToQuorumState        string    `json:"to_quorum_state,omitempty"`
	ReplicationLagMS     int64     `json:"replication_lag_ms"`
	DegradedFallbackUsed bool      `json:"degraded_fallback_used"`
	SnapshotSignature    string    `json:"snapshot_signature,omitempty"`
	ActorID              string    `json:"actor_id"`
	Version              int       `json:"version"`
	CreatedAt            time.Time `json:"created_at"`
}

type registerRequest struct {
	ID               string   `json:"id,omitempty"`
	HomeRegion       string   `json:"home_region"`
	ReplicaRegions   []string `json:"replica_regions"`
	GeoDNSRecord     string   `json:"geo_dns_record,omitempty"`
	ReplicationLagMS int64    `json:"replication_lag_ms"`
	PeerProbeURL     string   `json:"peer_probe_url,omitempty"`
}

type patchRequest struct {
	Version          *int     `json:"version"`
	HomeRegion       *string  `json:"home_region,omitempty"`
	ReplicaRegions   []string `json:"replica_regions,omitempty"`
	ReplicationLagMS *int64   `json:"replication_lag_ms,omitempty"`
	QuorumState      *string  `json:"quorum_state,omitempty"`
	PeerProbeURL     *string  `json:"peer_probe_url,omitempty"`
}

type probeResponse struct {
	ShardID              string        `json:"shard_id"`
	TenantID             string        `json:"tenant_id"`
	QuorumState          string        `json:"quorum_state"`
	DegradedFallbackUsed bool          `json:"degraded_fallback_used"`
	FallbackCode         string        `json:"fallback_code,omitempty"`
	ProbeStatus          int           `json:"probe_status,omitempty"`
	Shard                RegionalShard `json:"shard"`
}

func NewService(cfg Config) (*Service, error) {
	if cfg.DB == nil {
		return nil, errors.New("bbolt db is required")
	}
	if cfg.Guard == nil {
		return nil, errors.New("auth guard is required")
	}
	if len(cfg.HMACKey) != 32 {
		return nil, errors.New("hmac key must be 32 bytes")
	}

	if err := cfg.DB.Update(func(tx *bbolt.Tx) error {
		if _, err := tx.CreateBucketIfNotExists(shardsBucket); err != nil {
			return err
		}
		_, err := tx.CreateBucketIfNotExists(eventsBucket)
		return err
	}); err != nil {
		return nil, fmt.Errorf("init f36 buckets: %w", err)
	}

	idem := cfg.Idempotency
	if idem == nil {
		var ierr error

		idem, ierr = idempotency.NewStore(cfg.DB)

		if ierr != nil {

			return nil, fmt.Errorf("f36: init idempotency: %w", ierr)

		}
	}
	limiter := cfg.Limiter
	if limiter == nil {
		limiter = ratelimit.NewLimiter(20, 40)
	}
	client := cfg.HTTPClient
	if client == nil {
		client = resilienthttp.NewClient(resilienthttp.Config{
			ProviderCode:         ProviderCode,
			ConnectTimeout:       1500 * time.Millisecond,
			RequestTimeout:       5 * time.Second,
			MaxRetries:           3,
			FailureLimit:         5,
			Window:               30 * time.Second,
			BaseBackoff:          40 * time.Millisecond,
			AllowLoopbackForTest: cfg.AllowLoopbackForTest,
		})
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	keyCopy := make([]byte, len(cfg.HMACKey))
	copy(keyCopy, cfg.HMACKey)

	return &Service{
		db:                   cfg.DB,
		guard:                cfg.Guard,
		hmacKey:              keyCopy,
		idem:                 idem,
		limiter:              limiter,
		client:               client,
		allowLoopbackForTest: cfg.AllowLoopbackForTest,
		now:                  nowFn,
	}, nil
}

func (s *Service) RegisterRoutes(mux *http.ServeMux) {
	h := s.Handler()
	mux.Handle(CanonicalRoute, h)
	mux.Handle(CanonicalRoute+"/", h)
	mux.Handle(AliasRoute, h)
	mux.Handle(AliasRoute+"/", h)
}

func (s *Service) Handler() http.Handler {
	readHandler := s.guard.Middleware(readRoles, http.HandlerFunc(s.handleAuthorized))
	writeHandler := s.guard.Middleware(writeRoles, http.HandlerFunc(s.handleAuthorized))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			readHandler.ServeHTTP(w, r)
		case http.MethodPost, http.MethodPatch, http.MethodDelete:
			writeHandler.ServeHTTP(w, r)
		default:
			auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		}
	})
}

func (s *Service) handleAuthorized(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok || strings.TrimSpace(p.TenantID) == "" || strings.TrimSpace(p.ActorID) == "" {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}

	if allowed, retryAfter := s.limiter.Allow(p.TenantID); !allowed {
		secs := int(retryAfter.Seconds())
		if secs < 1 {
			secs = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		auth.WriteJSONError(w, http.StatusTooManyRequests, "RATE_LIMITED", "tenant rate limit exceeded")
		return
	}

	rel := stripRoutePrefix(r.URL.Path)
	parts := splitPath(rel)

	switch {
	case len(parts) == 0 && r.Method == http.MethodPost:
		s.handleRegister(w, r, p)
	case len(parts) == 0 && r.Method == http.MethodGet:
		s.handleList(w, r, p)
	case len(parts) == 1 && r.Method == http.MethodGet:
		s.handleGet(w, r, p, parts[0])
	case len(parts) == 1 && r.Method == http.MethodPatch:
		s.handlePatch(w, r, p, parts[0])
	case len(parts) == 1 && r.Method == http.MethodDelete:
		s.handleDelete(w, r, p, parts[0])
	case len(parts) == 2 && parts[1] == "snapshot" && r.Method == http.MethodGet:
		s.handleSnapshot(w, r, p, parts[0])
	case len(parts) == 2 && parts[1] == "probe" && r.Method == http.MethodPost:
		s.handleProbe(w, r, p, parts[0])
	default:
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "route not found")
	}
}

func (s *Service) handleRegister(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	rawBody, err := readBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}

	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idemKey != "" {
		rec, found, err := s.idem.Lookup(p.TenantID, "f36:register", idemKey, rawBody)
		if err != nil {
			auth.WriteJSONError(w, http.StatusConflict, "IDEMPOTENCY_CONFLICT", err.Error())
			return
		}
		if found {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Idempotency-Replay", "true")
			w.WriteHeader(rec.StatusCode)
			_, _ = w.Write(rec.ResponseBody)
			return
		}
	}

	var req registerRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON request body")
		return
	}

	if err := validateRegion(req.HomeRegion); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REGION", err.Error())
		return
	}
	replicas, err := normalizeReplicas(req.HomeRegion, req.ReplicaRegions)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REPLICA_REGIONS", err.Error())
		return
	}
	if req.ReplicationLagMS < 0 {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_LAG", "replication_lag_ms must be non-negative")
		return
	}
	if strings.TrimSpace(req.PeerProbeURL) != "" {
		if err := s.validateProbeURL(req.PeerProbeURL); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	now := s.now().UTC()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("shard-%d-%d", now.UnixNano(), s.seq.Add(1))
	}
	geoDNS := strings.TrimSpace(req.GeoDNSRecord)
	if geoDNS == "" {
		geoDNS = fmt.Sprintf("%s.%s.geo.vipro-vpn.internal", id, req.HomeRegion)
	}

	shard := RegionalShard{
		ID:               id,
		TenantID:         p.TenantID,
		HomeRegion:       req.HomeRegion,
		ReplicaRegions:   replicas,
		GeoDNSRecord:     geoDNS,
		ReplicationLagMS: req.ReplicationLagMS,
		QuorumState:      QuorumHealthy,
		PeerProbeURL:     strings.TrimSpace(req.PeerProbeURL),
		Version:          1,
		CreatedBy:        p.ActorID,
		UpdatedBy:        p.ActorID,
		CreatedAt:        now,
		UpdatedAt:        now,
	}

	snap, err := s.signSnapshot(&shard, now)
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "SIGNING_FAILED", "failed to sign routing snapshot")
		return
	}
	shard.SnapshotDigest = snap.Digest
	shard.SnapshotSignature = snap.Signature
	shard.Snapshot = snap

	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(shardsBucket)
		if raw := b.Get([]byte(id)); raw != nil {
			var existing RegionalShard
			if err := json.Unmarshal(raw, &existing); err == nil {
				if existing.DeletedAt != nil {
					return errShardTombstoned
				}
				return errors.New("shard id already exists")
			}
		}
		buf, err := json.Marshal(shard)
		if err != nil {
			return err
		}
		if err := b.Put([]byte(id), buf); err != nil {
			return err
		}
		return s.appendEventTx(tx, FailoverEvent{
			EventID:           fmt.Sprintf("evt-%d-%d", now.UnixNano(), s.seq.Add(1)),
			ShardID:           shard.ID,
			TenantID:          shard.TenantID,
			EventType:         CloudEventType,
			Action:            "register",
			ToRegion:          shard.HomeRegion,
			ToQuorumState:     shard.QuorumState,
			ReplicationLagMS:  shard.ReplicationLagMS,
			SnapshotSignature: shard.SnapshotSignature,
			ActorID:           p.ActorID,
			Version:           shard.Version,
			CreatedAt:         now,
		})
	})
	if err != nil {
		if errors.Is(err, errShardTombstoned) {
			auth.WriteJSONError(w, http.StatusConflict, "SHARD_TOMBSTONED", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusConflict, "SHARD_EXISTS", err.Error())
		return
	}

	respBytes, _ := json.Marshal(shard)
	if idemKey != "" {
		_ = s.idem.Save(p.TenantID, "f36:register", idemKey, rawBody, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) handleList(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	items := make([]RegionalShard, 0)
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(shardsBucket)
		return b.ForEach(func(_, v []byte) error {
			var sh RegionalShard
			if err := json.Unmarshal(v, &sh); err != nil {
				return nil
			}
			if sh.TenantID != p.TenantID || sh.DeletedAt != nil {
				return nil
			}
			items = append(items, sh)
			return nil
		})
	})
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "READ_FAILED", "failed to list regional shards")
		return
	}

	sort.Slice(items, func(i, j int) bool {
		return items[i].ID < items[j].ID
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items,
		"count": len(items),
	})
}

func (s *Service) handleGet(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	shard, err := s.getTenantShard(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "regional shard not found")
		return
	}
	writeJSON(w, http.StatusOK, shard)
}

func (s *Service) handlePatch(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	rawBody, err := readBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}

	var req patchRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON request body")
		return
	}
	if req.Version == nil || *req.Version < 1 {
		auth.WriteJSONError(w, http.StatusBadRequest, "VERSION_REQUIRED", "positive version is required for optimistic locking")
		return
	}
	if req.HomeRegion != nil {
		if err := validateRegion(*req.HomeRegion); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REGION", err.Error())
			return
		}
	}
	if req.QuorumState != nil && !isValidQuorumState(*req.QuorumState) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_QUORUM_STATE", "quorum_state must be healthy, draining, or failover")
		return
	}
	if req.ReplicationLagMS != nil && *req.ReplicationLagMS < 0 {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_LAG", "replication_lag_ms must be non-negative")
		return
	}
	if req.PeerProbeURL != nil && strings.TrimSpace(*req.PeerProbeURL) != "" {
		if err := s.validateProbeURL(*req.PeerProbeURL); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	now := s.now().UTC()
	var updated RegionalShard
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(shardsBucket)
		raw := b.Get([]byte(id))
		if raw == nil {
			return errNotFound
		}
		var existing RegionalShard
		if err := json.Unmarshal(raw, &existing); err != nil {
			return errNotFound
		}
		if existing.TenantID != p.TenantID || existing.DeletedAt != nil {
			return errNotFound
		}
		if existing.Version != *req.Version {
			return errVersionConflict
		}

		fromRegion := existing.HomeRegion
		fromState := existing.QuorumState

		if req.HomeRegion != nil {
			existing.HomeRegion = *req.HomeRegion
		}
		if req.ReplicaRegions != nil {
			reps, err := normalizeReplicas(existing.HomeRegion, req.ReplicaRegions)
			if err != nil {
				return fmt.Errorf("%w: %v", errInvalidTransition, err)
			}
			existing.ReplicaRegions = reps
		}
		if req.ReplicationLagMS != nil {
			existing.ReplicationLagMS = *req.ReplicationLagMS
		}
		if req.QuorumState != nil {
			existing.QuorumState = *req.QuorumState
		}
		if req.PeerProbeURL != nil {
			existing.PeerProbeURL = strings.TrimSpace(*req.PeerProbeURL)
		}

		existing.GeoDNSRecord = fmt.Sprintf("%s.%s.geo.vipro-vpn.internal", existing.ID, existing.HomeRegion)
		existing.Version++
		existing.UpdatedBy = p.ActorID
		existing.UpdatedAt = now

		snap, err := s.signSnapshot(&existing, now)
		if err != nil {
			return err
		}
		existing.SnapshotDigest = snap.Digest
		existing.SnapshotSignature = snap.Signature
		existing.Snapshot = snap

		buf, err := json.Marshal(existing)
		if err != nil {
			return err
		}
		if err := b.Put([]byte(id), buf); err != nil {
			return err
		}

		action := "update"
		switch existing.QuorumState {
		case QuorumDraining:
			action = "drain"
		case QuorumFailover:
			action = "failover"
		}
		if err := s.appendEventTx(tx, FailoverEvent{
			EventID:           fmt.Sprintf("evt-%d-%d", now.UnixNano(), s.seq.Add(1)),
			ShardID:           existing.ID,
			TenantID:          existing.TenantID,
			EventType:         CloudEventType,
			Action:            action,
			FromRegion:        fromRegion,
			ToRegion:          existing.HomeRegion,
			FromQuorumState:   fromState,
			ToQuorumState:     existing.QuorumState,
			ReplicationLagMS:  existing.ReplicationLagMS,
			SnapshotSignature: existing.SnapshotSignature,
			ActorID:           p.ActorID,
			Version:           existing.Version,
			CreatedAt:         now,
		}); err != nil {
			return err
		}

		updated = existing
		return nil
	})
	if err != nil {
		switch {
		case errors.Is(err, errNotFound):
			auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "regional shard not found")
		case errors.Is(err, errVersionConflict):
			auth.WriteJSONError(w, http.StatusConflict, "VERSION_CONFLICT", err.Error())
		case errors.Is(err, errInvalidTransition):
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REPLICA_REGIONS", err.Error())
		default:
			auth.WriteJSONError(w, http.StatusInternalServerError, "UPDATE_FAILED", "failed to update regional shard")
		}
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Service) handleDelete(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	now := s.now().UTC()
	var deletedVersion int
	err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(shardsBucket)
		raw := b.Get([]byte(id))
		if raw == nil {
			return errNotFound
		}
		var existing RegionalShard
		if err := json.Unmarshal(raw, &existing); err != nil {
			return errNotFound
		}
		if existing.TenantID != p.TenantID || existing.DeletedAt != nil {
			return errNotFound
		}

		existing.DeletedAt = &now
		existing.DeletedBy = p.ActorID
		existing.UpdatedAt = now
		existing.UpdatedBy = p.ActorID
		existing.Version++
		deletedVersion = existing.Version

		buf, err := json.Marshal(existing)
		if err != nil {
			return err
		}
		if err := b.Put([]byte(id), buf); err != nil {
			return err
		}
		return s.appendEventTx(tx, FailoverEvent{
			EventID:   fmt.Sprintf("evt-%d-%d", now.UnixNano(), s.seq.Add(1)),
			ShardID:   existing.ID,
			TenantID:  existing.TenantID,
			EventType: CloudEventType,
			Action:    "delete",
			ActorID:   p.ActorID,
			Version:   existing.Version,
			CreatedAt: now,
		})
	})
	if err != nil {
		if errors.Is(err, errNotFound) {
			auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "regional shard not found")
			return
		}
		auth.WriteJSONError(w, http.StatusInternalServerError, "DELETE_FAILED", "failed to soft-delete regional shard")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":         id,
		"deleted":    true,
		"deleted_at": now,
		"version":    deletedVersion,
	})
}

func (s *Service) handleSnapshot(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	shard, err := s.getTenantShard(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "regional shard not found")
		return
	}
	snap, err := s.signSnapshot(&shard, s.now().UTC())
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "SIGNING_FAILED", "failed to sign routing snapshot")
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Service) handleProbe(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	shard, err := s.getTenantShard(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "regional shard not found")
		return
	}
	if strings.TrimSpace(shard.PeerProbeURL) == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "MISSING_PROBE_URL", "peer_probe_url is not configured for this shard")
		return
	}
	if err := s.validateProbeURL(shard.PeerProbeURL); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
		return
	}

	probeReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, shard.PeerProbeURL, nil)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
		return
	}
	probeReq.Header.Set("User-Agent", "vipro-vpn-f36-replication-probe/1.0")

	resp, doErr := s.client.Do(r.Context(), p.TenantID, probeReq)
	probeStatus := 0
	degraded := false
	fallbackCode := ""
	if doErr != nil {
		degraded = true
		fallbackCode = ErrCodeProviderUnavailable
	} else {
		probeStatus = resp.StatusCode
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode >= 400 {
			degraded = true
			fallbackCode = ErrCodeProviderUnavailable
		}
	}

	now := s.now().UTC()
	var updated RegionalShard
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(shardsBucket)
		raw := b.Get([]byte(id))
		if raw == nil {
			return errNotFound
		}
		var existing RegionalShard
		if err := json.Unmarshal(raw, &existing); err != nil {
			return errNotFound
		}
		if existing.TenantID != p.TenantID || existing.DeletedAt != nil {
			return errNotFound
		}

		existing.DegradedFallbackUsed = degraded
		existing.LastProbeAt = &now
		if degraded {
			existing.LastProbeCode = ErrCodeProviderUnavailable
		} else {
			existing.LastProbeCode = fmt.Sprintf("HTTP_%d", probeStatus)
		}
		existing.UpdatedAt = now
		existing.UpdatedBy = p.ActorID
		existing.Version++

		snap, err := s.signSnapshot(&existing, now)
		if err != nil {
			return err
		}
		existing.SnapshotDigest = snap.Digest
		existing.SnapshotSignature = snap.Signature
		existing.Snapshot = snap

		buf, err := json.Marshal(existing)
		if err != nil {
			return err
		}
		if err := b.Put([]byte(id), buf); err != nil {
			return err
		}

		action := "probe_ok"
		if degraded {
			action = "probe_degraded"
		}
		if err := s.appendEventTx(tx, FailoverEvent{
			EventID:              fmt.Sprintf("evt-%d-%d", now.UnixNano(), s.seq.Add(1)),
			ShardID:              existing.ID,
			TenantID:             existing.TenantID,
			EventType:            CloudEventType,
			Action:               action,
			ToRegion:             existing.HomeRegion,
			ToQuorumState:        existing.QuorumState,
			ReplicationLagMS:     existing.ReplicationLagMS,
			DegradedFallbackUsed: degraded,
			SnapshotSignature:    existing.SnapshotSignature,
			ActorID:              p.ActorID,
			Version:              existing.Version,
			CreatedAt:            now,
		}); err != nil {
			return err
		}
		updated = existing
		return nil
	})
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "PROBE_PERSIST_FAILED", "failed to persist probe result")
		return
	}

	writeJSON(w, http.StatusOK, probeResponse{
		ShardID:              updated.ID,
		TenantID:             updated.TenantID,
		QuorumState:          updated.QuorumState,
		DegradedFallbackUsed: degraded,
		FallbackCode:         fallbackCode,
		ProbeStatus:          probeStatus,
		Shard:                updated,
	})
}

func (s *Service) VerifySnapshotSignature(snap RoutingSnapshot) bool {
	if snap.Signature == "" {
		return false
	}
	payload, err := canonicalSnapshotBytes(snap)
	if err != nil {
		return false
	}
	return crypto.VerifyHMACSHA256(s.hmacKey, payload, snap.Signature)
}

func (s *Service) signSnapshot(shard *RegionalShard, issuedAt time.Time) (*RoutingSnapshot, error) {
	replicas := make([]string, len(shard.ReplicaRegions))
	copy(replicas, shard.ReplicaRegions)
	sort.Strings(replicas)

	snap := RoutingSnapshot{
		ShardID:              shard.ID,
		TenantID:             shard.TenantID,
		HomeRegion:           shard.HomeRegion,
		ReplicaRegions:       replicas,
		GeoDNSRecord:         shard.GeoDNSRecord,
		ReplicationLagMS:     shard.ReplicationLagMS,
		QuorumState:          shard.QuorumState,
		DegradedFallbackUsed: shard.DegradedFallbackUsed,
		Version:              shard.Version,
		IssuedAt:             issuedAt.UTC(),
	}
	payload, err := canonicalSnapshotBytes(snap)
	if err != nil {
		return nil, err
	}
	sig, err := crypto.SignHMACSHA256(s.hmacKey, payload)
	if err != nil {
		return nil, err
	}
	snap.Digest = crypto.SHA256Hex(payload)
	snap.Signature = sig
	return &snap, nil
}

func canonicalSnapshotBytes(snap RoutingSnapshot) ([]byte, error) {
	clean := RoutingSnapshot{
		ShardID:              snap.ShardID,
		TenantID:             snap.TenantID,
		HomeRegion:           snap.HomeRegion,
		ReplicaRegions:       snap.ReplicaRegions,
		GeoDNSRecord:         snap.GeoDNSRecord,
		ReplicationLagMS:     snap.ReplicationLagMS,
		QuorumState:          snap.QuorumState,
		DegradedFallbackUsed: snap.DegradedFallbackUsed,
		Version:              snap.Version,
		IssuedAt:             snap.IssuedAt.UTC(),
	}
	if clean.ReplicaRegions == nil {
		clean.ReplicaRegions = []string{}
	}
	return json.Marshal(clean)
}

func (s *Service) getTenantShard(tenantID, id string) (RegionalShard, error) {
	var sh RegionalShard
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(shardsBucket)
		raw := b.Get([]byte(id))
		if raw == nil {
			return errNotFound
		}
		if err := json.Unmarshal(raw, &sh); err != nil {
			return errNotFound
		}
		if sh.TenantID != tenantID || sh.DeletedAt != nil {
			return errNotFound
		}
		return nil
	})
	return sh, err
}

func (s *Service) appendEventTx(tx *bbolt.Tx, ev FailoverEvent) error {
	buf, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	return tx.Bucket(eventsBucket).Put([]byte(ev.EventID), buf)
}

func (s *Service) validateProbeURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return errors.New("invalid probe URL")
	}
	if u.Scheme != "https" && (!s.allowLoopbackForTest || u.Scheme != "http") {
		return errors.New("probe URL scheme must be https")
	}
	if u.User != nil {
		return errors.New("probe URL must not contain userinfo")
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("probe URL host is required")
	}
	if strings.EqualFold(host, "localhost") && !s.allowLoopbackForTest {
		return errors.New("loopback probe URL rejected")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() && s.allowLoopbackForTest {
			return nil
		}
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
			return errors.New("probe URL targets disallowed internal or link-local address")
		}
	}
	return nil
}

func validateRegion(r string) error {
	r = strings.TrimSpace(r)
	if !regionRegexp.MatchString(r) {
		return fmt.Errorf("invalid region code %q", r)
	}
	return nil
}

func normalizeReplicas(home string, raw []string) ([]string, error) {
	seen := map[string]struct{}{home: {}}
	out := make([]string, 0, len(raw))
	for _, reg := range raw {
		reg = strings.TrimSpace(reg)
		if err := validateRegion(reg); err != nil {
			return nil, err
		}
		if _, dup := seen[reg]; dup {
			return nil, fmt.Errorf("duplicate or home region %q in replica_regions", reg)
		}
		seen[reg] = struct{}{}
		out = append(out, reg)
	}
	sort.Strings(out)
	return out, nil
}

func isValidQuorumState(s string) bool {
	return s == QuorumHealthy || s == QuorumDraining || s == QuorumFailover
}

func stripRoutePrefix(path string) string {
	switch {
	case strings.HasPrefix(path, CanonicalRoute):
		return strings.TrimPrefix(path, CanonicalRoute)
	case strings.HasPrefix(path, AliasRoute):
		return strings.TrimPrefix(path, AliasRoute)
	default:
		return path
	}
}

func splitPath(rel string) []string {
	rel = strings.Trim(rel, "/")
	if rel == "" {
		return nil
	}
	return strings.Split(rel, "/")
}

func readBody(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, errors.New("empty request body")
	}
	defer r.Body.Close()
	buf, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(buf) > maxRequestBodyBytes {
		return nil, errors.New("request body exceeds maximum size")
	}
	if len(bytes.TrimSpace(buf)) == 0 {
		return nil, errors.New("empty request body")
	}
	return buf, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	buf, err := json.Marshal(v)
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "ENCODE_FAILED", "failed to encode JSON response")
		return
	}
	writeRawJSON(w, status, buf)
}

func writeRawJSON(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
