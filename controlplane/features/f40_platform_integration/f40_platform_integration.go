package f40_platform_integration

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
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
	FeatureCode                = "R28-F40"
	PlatformIDP8               = "P8"
	CloudEventSpecVersion      = "1.0"
	CloudEventSource           = "urn:vipro-vpn:controlplane:r28-f40"
	CloudEventType             = "com.aether.r28.final_platform_integration_p8_aether_edge_geo_su.v1"
	CanonicalRoute             = "/api/v2/vipro_vpn/final-platform-integration"
	AliasRoute                 = "/api/v2/platform/p8-bridge"
	ProviderCode               = "OWN05"
	ErrCodeProviderUnavailable = "OWN05_PROVIDER_UNAVAILABLE"

	StatusActive   = "active"
	StatusDegraded = "degraded"
	StatusDraining = "draining"

	maxRequestBodyBytes = 1 << 20
)

var (
	bindingsBucket    = []byte("f40_platform_bindings")
	cloudEventsBucket = []byte("f40_cloudevents_log")

	allowedRepos = map[string]struct{}{
		"R13": {},
		"R25": {},
		"R28": {},
		"R31": {},
		"R32": {},
	}

	readRoles  = []string{"admin", "operator", "viewer", "reader"}
	writeRoles = []string{"admin", "operator"}
)

var (
	errNotFound          = errors.New("platform integration binding not found")
	errVersionConflict   = errors.New("optimistic locking version conflict")
	errBindingTombstoned = errors.New("platform integration binding is soft-deleted and cannot be resurrected")
	errInvalidRequest    = errors.New("invalid platform integration binding request")
)

// Config configures the R28-F40 platform integration Service.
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

// Service implements R28-F40 (Final Platform Integration — P8 Aether Edge & Geo Suite).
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

// CloudEventEnvelope is an HMAC-SHA256 signed CloudEvents 1.0 envelope.
type CloudEventEnvelope struct {
	SpecVersion     string         `json:"specversion"`
	ID              string         `json:"id"`
	Source          string         `json:"source"`
	Type            string         `json:"type"`
	Subject         string         `json:"subject"`
	Time            time.Time      `json:"time"`
	DataContentType string         `json:"datacontenttype"`
	TenantID        string         `json:"tenant_id"`
	PlatformID      string         `json:"platform_id"`
	ZedToken        string         `json:"zed_token"`
	Action          string         `json:"action"`
	Data            CloudEventData `json:"data"`
	Digest          string         `json:"digest,omitempty"`
	Signature       string         `json:"signature,omitempty"`
}

// CloudEventData holds the canonical payload inside a CloudEventEnvelope.
type CloudEventData struct {
	BindingID            string   `json:"binding_id"`
	ParticipatingRepos   []string `json:"participating_repos"`
	StandaloneMode       bool     `json:"standalone_mode"`
	Status               string   `json:"status"`
	DegradedFallbackUsed bool     `json:"degraded_fallback_used"`
	ActorID              string   `json:"actor_id"`
	Version              int      `json:"version"`
}

// PlatformIntegrationBinding represents a P8 Aether Edge & Geo Suite binding record.
type PlatformIntegrationBinding struct {
	ID                   string              `json:"id"`
	TenantID             string              `json:"tenant_id"`
	PlatformID           string              `json:"platform_id"`
	ParticipatingRepos   []string            `json:"participating_repos"`
	ZedToken             string              `json:"zed_token"`
	StandaloneMode       bool                `json:"standalone_mode"`
	Status               string              `json:"status"`
	PeerBridgeURL        string              `json:"peer_bridge_url,omitempty"`
	DegradedFallbackUsed bool                `json:"degraded_fallback_used"`
	LastDispatchCode     string              `json:"last_dispatch_code,omitempty"`
	LastDispatchAt       *time.Time          `json:"last_dispatch_at,omitempty"`
	EnvelopeDigest       string              `json:"envelope_digest"`
	EnvelopeSignature    string              `json:"envelope_signature"`
	LatestEvent          *CloudEventEnvelope `json:"latest_event,omitempty"`
	Version              int                 `json:"version"`
	CreatedBy            string              `json:"created_by"`
	UpdatedBy            string              `json:"updated_by"`
	CreatedAt            time.Time           `json:"created_at"`
	UpdatedAt            time.Time           `json:"updated_at"`
	DeletedAt            *time.Time          `json:"deleted_at,omitempty"`
	DeletedBy            string              `json:"deleted_by,omitempty"`
}

type createRequest struct {
	ID                 string   `json:"id,omitempty"`
	PlatformID         string   `json:"platform_id"`
	ParticipatingRepos []string `json:"participating_repos"`
	ZedToken           string   `json:"zed_token"`
	StandaloneMode     *bool    `json:"standalone_mode,omitempty"`
	PeerBridgeURL      string   `json:"peer_bridge_url,omitempty"`
}

type patchRequest struct {
	Version            *int     `json:"version"`
	ParticipatingRepos []string `json:"participating_repos,omitempty"`
	ZedToken           *string  `json:"zed_token,omitempty"`
	StandaloneMode     *bool    `json:"standalone_mode,omitempty"`
	Status             *string  `json:"status,omitempty"`
	PeerBridgeURL      *string  `json:"peer_bridge_url,omitempty"`
}

type dispatchResponse struct {
	BindingID            string                     `json:"binding_id"`
	TenantID             string                     `json:"tenant_id"`
	PlatformID           string                     `json:"platform_id"`
	StandaloneMode       bool                       `json:"standalone_mode"`
	DegradedFallbackUsed bool                       `json:"degraded_fallback_used"`
	FallbackCode         string                     `json:"fallback_code,omitempty"`
	DispatchStatus       int                        `json:"dispatch_status,omitempty"`
	Binding              PlatformIntegrationBinding `json:"binding"`
}

// NewService initializes bbolt buckets and constructs the F40 Service.
func NewService(cfg Config) (*Service, error) {
	if cfg.DB == nil {
		return nil, errors.New("bbolt db is required")
	}
	if cfg.Guard == nil {
		return nil, errors.New("auth guard is required")
	}
	if len(cfg.HMACKey) < crypto.MinMasterSecretBytes {
		return nil, errors.New("hmac key must be at least 32 bytes")
	}

	if err := cfg.DB.Update(func(tx *bbolt.Tx) error {
		if _, err := tx.CreateBucketIfNotExists(bindingsBucket); err != nil {
			return err
		}
		_, err := tx.CreateBucketIfNotExists(cloudEventsBucket)
		return err
	}); err != nil {
		return nil, fmt.Errorf("init f40 buckets: %w", err)
	}

	idem := cfg.Idempotency
	if idem == nil {
		var ierr error
		idem, ierr = idempotency.NewStore(cfg.DB)
		if ierr != nil {
			return nil, fmt.Errorf("f40: init idempotency: %w", ierr)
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

// RegisterRoutes mounts the canonical and alias HTTP routes on mux.
func (s *Service) RegisterRoutes(mux *http.ServeMux) {
	h := s.Handler()
	mux.Handle(CanonicalRoute, h)
	mux.Handle(CanonicalRoute+"/", h)
	mux.Handle(AliasRoute, h)
	mux.Handle(AliasRoute+"/", h)
}

// Handler returns an auth-guarded HTTP handler with Cache-Control: no-store.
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
		s.handleCreate(w, r, p)
	case len(parts) == 0 && r.Method == http.MethodGet:
		s.handleList(w, r, p)
	case len(parts) == 1 && r.Method == http.MethodGet:
		s.handleGet(w, r, p, parts[0])
	case len(parts) == 1 && r.Method == http.MethodPatch:
		s.handlePatch(w, r, p, parts[0])
	case len(parts) == 1 && r.Method == http.MethodDelete:
		s.handleDelete(w, r, p, parts[0])
	case len(parts) == 2 && parts[1] == "cloudevents" && r.Method == http.MethodGet:
		s.handleListCloudEvents(w, r, p, parts[0])
	case len(parts) == 2 && parts[1] == "dispatch" && r.Method == http.MethodPost:
		s.handleDispatch(w, r, p, parts[0])
	default:
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "route not found")
	}
}

func (s *Service) handleCreate(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	rawBody, err := readBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}

	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idemKey != "" {
		rec, found, err := s.idem.Lookup(p.TenantID, "f40:create", idemKey, rawBody)
		if err != nil {
			auth.WriteJSONError(w, http.StatusConflict, "IDEMPOTENCY_CONFLICT", err.Error())
			return
		}
		if found {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Idempotency-Replay", "true")
			w.WriteHeader(rec.StatusCode)
			_, _ = w.Write(rec.ResponseBody)
			return
		}
	}

	var req createRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON request body")
		return
	}

	platformID := strings.TrimSpace(req.PlatformID)
	if platformID == "" {
		platformID = PlatformIDP8
	}
	if platformID != PlatformIDP8 {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PLATFORM_ID", "platform_id must be P8")
		return
	}

	repos, err := normalizeRepos(req.ParticipatingRepos)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REPOS", err.Error())
		return
	}

	zedToken := strings.TrimSpace(req.ZedToken)
	if zedToken == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "ZED_TOKEN_REQUIRED", "zed_token is required for ReBAC consistency")
		return
	}

	peerURL := strings.TrimSpace(req.PeerBridgeURL)
	if peerURL != "" {
		if err := s.validatePeerURL(peerURL); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PEER_URL", err.Error())
			return
		}
	}

	standalone := true
	if req.StandaloneMode != nil {
		standalone = *req.StandaloneMode
	}

	now := s.now().UTC()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("p8bind-%d-%d", now.UnixNano(), s.seq.Add(1))
	}

	binding := PlatformIntegrationBinding{
		ID:                 id,
		TenantID:           p.TenantID,
		PlatformID:         platformID,
		ParticipatingRepos: repos,
		ZedToken:           zedToken,
		StandaloneMode:     standalone,
		Status:             StatusActive,
		PeerBridgeURL:      peerURL,
		Version:            1,
		CreatedBy:          p.ActorID,
		UpdatedBy:          p.ActorID,
		CreatedAt:          now,
		UpdatedAt:          now,
	}

	env, err := s.signCloudEvent(&binding, "create", p.ActorID, now)
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "SIGNING_FAILED", "failed to sign CloudEvent envelope")
		return
	}
	binding.EnvelopeDigest = env.Digest
	binding.EnvelopeSignature = env.Signature
	binding.LatestEvent = env

	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bindingsBucket)
		if raw := b.Get([]byte(id)); raw != nil {
			var existing PlatformIntegrationBinding
			if err := json.Unmarshal(raw, &existing); err == nil {
				if existing.DeletedAt != nil {
					return errBindingTombstoned
				}
				return errors.New("binding id already exists")
			}
		}
		buf, err := json.Marshal(binding)
		if err != nil {
			return err
		}
		if err := b.Put([]byte(id), buf); err != nil {
			return err
		}
		return s.appendCloudEventTx(tx, *env)
	})
	if err != nil {
		if errors.Is(err, errBindingTombstoned) {
			auth.WriteJSONError(w, http.StatusConflict, "BINDING_TOMBSTONED", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusConflict, "BINDING_EXISTS", err.Error())
		return
	}

	respBytes, _ := json.Marshal(binding)
	if idemKey != "" {
		_ = s.idem.Save(p.TenantID, "f40:create", idemKey, rawBody, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) handleList(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	items := make([]PlatformIntegrationBinding, 0)
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bindingsBucket)
		return b.ForEach(func(_, v []byte) error {
			var rec PlatformIntegrationBinding
			if err := json.Unmarshal(v, &rec); err != nil {
				return nil
			}
			if rec.TenantID != p.TenantID || rec.DeletedAt != nil {
				return nil
			}
			items = append(items, rec)
			return nil
		})
	})
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "READ_FAILED", "failed to list platform integration bindings")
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
	binding, err := s.getTenantBinding(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "platform integration binding not found")
		return
	}
	writeJSON(w, http.StatusOK, binding)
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
	if req.Status != nil && !isValidStatus(*req.Status) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_STATUS", "status must be active, degraded, or draining")
		return
	}
	if req.ZedToken != nil && strings.TrimSpace(*req.ZedToken) == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "ZED_TOKEN_REQUIRED", "zed_token must be non-empty")
		return
	}
	if req.PeerBridgeURL != nil && strings.TrimSpace(*req.PeerBridgeURL) != "" {
		if err := s.validatePeerURL(*req.PeerBridgeURL); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PEER_URL", err.Error())
			return
		}
	}

	now := s.now().UTC()
	var updated PlatformIntegrationBinding
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bindingsBucket)
		raw := b.Get([]byte(id))
		if raw == nil {
			return errNotFound
		}
		var existing PlatformIntegrationBinding
		if err := json.Unmarshal(raw, &existing); err != nil {
			return errNotFound
		}
		if existing.TenantID != p.TenantID || existing.DeletedAt != nil {
			return errNotFound
		}
		if existing.Version != *req.Version {
			return errVersionConflict
		}

		if req.ParticipatingRepos != nil {
			repos, err := normalizeRepos(req.ParticipatingRepos)
			if err != nil {
				return fmt.Errorf("%w: %v", errInvalidRequest, err)
			}
			existing.ParticipatingRepos = repos
		}
		if req.ZedToken != nil {
			existing.ZedToken = strings.TrimSpace(*req.ZedToken)
		}
		if req.StandaloneMode != nil {
			existing.StandaloneMode = *req.StandaloneMode
		}
		if req.Status != nil {
			existing.Status = *req.Status
		}
		if req.PeerBridgeURL != nil {
			existing.PeerBridgeURL = strings.TrimSpace(*req.PeerBridgeURL)
		}

		existing.Version++
		existing.UpdatedBy = p.ActorID
		existing.UpdatedAt = now

		env, err := s.signCloudEvent(&existing, "update", p.ActorID, now)
		if err != nil {
			return err
		}
		existing.EnvelopeDigest = env.Digest
		existing.EnvelopeSignature = env.Signature
		existing.LatestEvent = env

		buf, err := json.Marshal(existing)
		if err != nil {
			return err
		}
		if err := b.Put([]byte(id), buf); err != nil {
			return err
		}
		if err := s.appendCloudEventTx(tx, *env); err != nil {
			return err
		}
		updated = existing
		return nil
	})
	if err != nil {
		switch {
		case errors.Is(err, errNotFound):
			auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "platform integration binding not found")
		case errors.Is(err, errVersionConflict):
			auth.WriteJSONError(w, http.StatusConflict, "VERSION_CONFLICT", err.Error())
		case errors.Is(err, errInvalidRequest):
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REPOS", err.Error())
		default:
			auth.WriteJSONError(w, http.StatusInternalServerError, "UPDATE_FAILED", "failed to update platform integration binding")
		}
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Service) handleDelete(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	now := s.now().UTC()
	var deletedVersion int
	err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bindingsBucket)
		raw := b.Get([]byte(id))
		if raw == nil {
			return errNotFound
		}
		var existing PlatformIntegrationBinding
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
		existing.Status = StatusDraining
		existing.Version++
		deletedVersion = existing.Version

		env, err := s.signCloudEvent(&existing, "delete", p.ActorID, now)
		if err != nil {
			return err
		}
		existing.EnvelopeDigest = env.Digest
		existing.EnvelopeSignature = env.Signature
		existing.LatestEvent = env

		buf, err := json.Marshal(existing)
		if err != nil {
			return err
		}
		if err := b.Put([]byte(id), buf); err != nil {
			return err
		}
		return s.appendCloudEventTx(tx, *env)
	})
	if err != nil {
		if errors.Is(err, errNotFound) {
			auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "platform integration binding not found")
			return
		}
		auth.WriteJSONError(w, http.StatusInternalServerError, "DELETE_FAILED", "failed to soft-delete platform integration binding")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":         id,
		"deleted":    true,
		"deleted_at": now,
		"version":    deletedVersion,
	})
}

func (s *Service) handleListCloudEvents(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	if _, err := s.getTenantBinding(p.TenantID, id); err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "platform integration binding not found")
		return
	}

	events := make([]CloudEventEnvelope, 0)
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(cloudEventsBucket)
		return b.ForEach(func(_, v []byte) error {
			var env CloudEventEnvelope
			if err := json.Unmarshal(v, &env); err != nil {
				return nil
			}
			if env.TenantID != p.TenantID || env.Data.BindingID != id {
				return nil
			}
			events = append(events, env)
			return nil
		})
	})
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "READ_FAILED", "failed to list CloudEvents")
		return
	}

	sort.Slice(events, func(i, j int) bool {
		if !events[i].Time.Equal(events[j].Time) {
			return events[i].Time.Before(events[j].Time)
		}
		return events[i].ID < events[j].ID
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"items": events,
		"count": len(events),
	})
}

func (s *Service) handleDispatch(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	binding, err := s.getTenantBinding(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "platform integration binding not found")
		return
	}
	if strings.TrimSpace(binding.PeerBridgeURL) == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "MISSING_PEER_URL", "peer_bridge_url is not configured for this binding")
		return
	}
	if err := s.validatePeerURL(binding.PeerBridgeURL); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PEER_URL", err.Error())
		return
	}

	dispatchReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, binding.PeerBridgeURL, nil)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PEER_URL", err.Error())
		return
	}
	dispatchReq.Header.Set("User-Agent", "vipro-vpn-f40-p8-bridge/1.0")
	dispatchReq.Header.Set("Ce-Specversion", CloudEventSpecVersion)
	dispatchReq.Header.Set("Ce-Type", CloudEventType)
	dispatchReq.Header.Set("Ce-Source", CloudEventSource)

	resp, doErr := s.client.Do(r.Context(), p.TenantID, dispatchReq)
	dispatchStatus := 0
	degraded := false
	fallbackCode := ""
	if doErr != nil {
		degraded = true
		fallbackCode = ErrCodeProviderUnavailable
	} else {
		dispatchStatus = resp.StatusCode
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode >= 400 {
			degraded = true
			fallbackCode = ErrCodeProviderUnavailable
		}
	}

	now := s.now().UTC()
	var updated PlatformIntegrationBinding
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bindingsBucket)
		raw := b.Get([]byte(id))
		if raw == nil {
			return errNotFound
		}
		var existing PlatformIntegrationBinding
		if err := json.Unmarshal(raw, &existing); err != nil {
			return errNotFound
		}
		if existing.TenantID != p.TenantID || existing.DeletedAt != nil {
			return errNotFound
		}

		existing.DegradedFallbackUsed = degraded
		existing.LastDispatchAt = &now
		if degraded {
			existing.StandaloneMode = true
			existing.Status = StatusDegraded
			existing.LastDispatchCode = ErrCodeProviderUnavailable
		} else {
			existing.Status = StatusActive
			existing.LastDispatchCode = fmt.Sprintf("HTTP_%d", dispatchStatus)
		}
		existing.UpdatedAt = now
		existing.UpdatedBy = p.ActorID
		existing.Version++

		action := "dispatch_ok"
		if degraded {
			action = "dispatch_degraded"
		}
		env, err := s.signCloudEvent(&existing, action, p.ActorID, now)
		if err != nil {
			return err
		}
		existing.EnvelopeDigest = env.Digest
		existing.EnvelopeSignature = env.Signature
		existing.LatestEvent = env

		buf, err := json.Marshal(existing)
		if err != nil {
			return err
		}
		if err := b.Put([]byte(id), buf); err != nil {
			return err
		}
		if err := s.appendCloudEventTx(tx, *env); err != nil {
			return err
		}
		updated = existing
		return nil
	})
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "DISPATCH_PERSIST_FAILED", "failed to persist dispatch result")
		return
	}

	writeJSON(w, http.StatusOK, dispatchResponse{
		BindingID:            updated.ID,
		TenantID:             updated.TenantID,
		PlatformID:           updated.PlatformID,
		StandaloneMode:       updated.StandaloneMode,
		DegradedFallbackUsed: degraded,
		FallbackCode:         fallbackCode,
		DispatchStatus:       dispatchStatus,
		Binding:              updated,
	})
}

// VerifyCloudEventSignature verifies the HMAC-SHA256 signature of a CloudEventEnvelope in constant time.
func (s *Service) VerifyCloudEventSignature(env CloudEventEnvelope) bool {
	if env.Signature == "" {
		return false
	}
	payload, err := canonicalCloudEventBytes(env)
	if err != nil {
		return false
	}
	return crypto.VerifyHMACSHA256(s.hmacKey, payload, env.Signature)
}

func (s *Service) signCloudEvent(binding *PlatformIntegrationBinding, action, actorID string, issuedAt time.Time) (*CloudEventEnvelope, error) {
	repos := make([]string, len(binding.ParticipatingRepos))
	copy(repos, binding.ParticipatingRepos)
	sort.Strings(repos)

	env := CloudEventEnvelope{
		SpecVersion:     CloudEventSpecVersion,
		ID:              fmt.Sprintf("ce-%d-%d", issuedAt.UnixNano(), s.seq.Add(1)),
		Source:          CloudEventSource,
		Type:            CloudEventType,
		Subject:         binding.ID,
		Time:            issuedAt.UTC(),
		DataContentType: "application/json",
		TenantID:        binding.TenantID,
		PlatformID:      binding.PlatformID,
		ZedToken:        binding.ZedToken,
		Action:          action,
		Data: CloudEventData{
			BindingID:            binding.ID,
			ParticipatingRepos:   repos,
			StandaloneMode:       binding.StandaloneMode,
			Status:               binding.Status,
			DegradedFallbackUsed: binding.DegradedFallbackUsed,
			ActorID:              actorID,
			Version:              binding.Version,
		},
	}

	payload, err := canonicalCloudEventBytes(env)
	if err != nil {
		return nil, err
	}
	sig, err := crypto.SignHMACSHA256(s.hmacKey, payload)
	if err != nil {
		return nil, err
	}
	env.Digest = crypto.SHA256Hex(payload)
	env.Signature = sig
	return &env, nil
}

func canonicalCloudEventBytes(env CloudEventEnvelope) ([]byte, error) {
	repos := make([]string, len(env.Data.ParticipatingRepos))
	copy(repos, env.Data.ParticipatingRepos)
	sort.Strings(repos)

	clean := CloudEventEnvelope{
		SpecVersion:     env.SpecVersion,
		ID:              env.ID,
		Source:          env.Source,
		Type:            env.Type,
		Subject:         env.Subject,
		Time:            env.Time.UTC(),
		DataContentType: env.DataContentType,
		TenantID:        env.TenantID,
		PlatformID:      env.PlatformID,
		ZedToken:        env.ZedToken,
		Action:          env.Action,
		Data: CloudEventData{
			BindingID:            env.Data.BindingID,
			ParticipatingRepos:   repos,
			StandaloneMode:       env.Data.StandaloneMode,
			Status:               env.Data.Status,
			DegradedFallbackUsed: env.Data.DegradedFallbackUsed,
			ActorID:              env.Data.ActorID,
			Version:              env.Data.Version,
		},
	}
	return json.Marshal(clean)
}

func (s *Service) getTenantBinding(tenantID, id string) (PlatformIntegrationBinding, error) {
	var rec PlatformIntegrationBinding
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bindingsBucket)
		raw := b.Get([]byte(id))
		if raw == nil {
			return errNotFound
		}
		if err := json.Unmarshal(raw, &rec); err != nil {
			return errNotFound
		}
		if rec.TenantID != tenantID || rec.DeletedAt != nil {
			return errNotFound
		}
		return nil
	})
	return rec, err
}

func (s *Service) appendCloudEventTx(tx *bbolt.Tx, env CloudEventEnvelope) error {
	buf, err := json.Marshal(env)
	if err != nil {
		return err
	}
	return tx.Bucket(cloudEventsBucket).Put([]byte(env.ID), buf)
}

func (s *Service) validatePeerURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return errors.New("invalid peer bridge URL")
	}
	if u.Scheme != "https" && (!s.allowLoopbackForTest || u.Scheme != "http") {
		return errors.New("peer bridge URL scheme must be https")
	}
	if u.User != nil {
		return errors.New("peer bridge URL must not contain userinfo")
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("peer bridge URL host is required")
	}
	if strings.EqualFold(host, "localhost") && !s.allowLoopbackForTest {
		return errors.New("loopback peer bridge URL rejected")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() && s.allowLoopbackForTest {
			return nil
		}
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
			return errors.New("peer bridge URL targets disallowed internal or link-local address")
		}
	}
	return nil
}

func normalizeRepos(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, errors.New("participating_repos must contain at least one repo")
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		code := strings.ToUpper(strings.TrimSpace(r))
		if _, ok := allowedRepos[code]; !ok {
			return nil, fmt.Errorf("unsupported participating repo %q (allowed: R13, R25, R28, R31, R32)", r)
		}
		if _, dup := seen[code]; dup {
			continue
		}
		seen[code] = struct{}{}
		out = append(out, code)
	}
	sort.Strings(out)
	return out, nil
}

func isValidStatus(s string) bool {
	return s == StatusActive || s == StatusDegraded || s == StatusDraining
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
