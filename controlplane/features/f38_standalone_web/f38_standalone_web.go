package f38_standalone_web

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
	FeatureCode                = "R28-F38"
	Tier                       = "Own-Essential"
	ServiceScope               = "internal.own.v1"
	CloudEventType             = "com.aether.r28.standalone_web_application.v1"
	CanonicalRoute             = "/api/v2/vipro_vpn/standalone-web-application"
	AliasRoute                 = "/api/v2/session/bootstrap"
	ProviderCode               = "OWN13"
	ErrCodeProviderUnavailable = "OWN13_PROVIDER_UNAVAILABLE"

	maxRequestBodyBytes = 1 << 20
)

var (
	sessionsBucket = []byte("f38_web_sessions")
	apiKeysBucket  = []byte("f38_web_api_keys")

	supportedRoutes = []string{
		"/overview",
		"/fleet",
		"/relays",
		"/policies",
		"/metering",
		"/audit",
	}

	readRoles  = []string{"admin", "operator", "viewer", "reader"}
	writeRoles = []string{"admin", "operator"}
)

var (
	errNotFound          = errors.New("workspace session not found")
	errVersionConflict   = errors.New("optimistic locking version conflict")
	errSessionTombstoned = errors.New("workspace session is soft-deleted and cannot be resurrected")
	errInvalidRequest    = errors.New("invalid workspace session request")
)

// Config configures the R28-F38 Standalone Web Application service.
type Config struct {
	DB                   *bbolt.DB
	Guard                *auth.Guard
	HMACKey              []byte
	EncryptionKey        []byte
	Idempotency          *idempotency.Store
	Limiter              *ratelimit.Limiter
	HTTPClient           *resilienthttp.Client
	AllowLoopbackForTest bool
	Now                  func() time.Time
}

// Service implements R28-F38 (Standalone Web Application) with ACID bbolt persistence.
type Service struct {
	db                   *bbolt.DB
	guard                *auth.Guard
	hmacKey              []byte
	encKey               []byte
	idem                 *idempotency.Store
	limiter              *ratelimit.Limiter
	client               *resilienthttp.Client
	allowLoopbackForTest bool
	now                  func() time.Time
	seq                  atomic.Uint64
}

// WorkspacePreferences stores per-session UI and navigation preferences.
type WorkspacePreferences struct {
	Theme        string `json:"theme"`
	DefaultRoute string `json:"default_route"`
	Timezone     string `json:"timezone"`
	CompactMode  bool   `json:"compact_mode"`
	Locale       string `json:"locale"`
}

// OnboardingItem represents a step in the guided workspace onboarding checklist.
type OnboardingItem struct {
	ID          string     `json:"id"`
	Title       string     `json:"title"`
	Completed   bool       `json:"completed"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
}

// WebAPIKeyRecord is persisted in the f38_web_api_keys bbolt bucket with an AES-256-GCM encrypted secret.
type WebAPIKeyRecord struct {
	ID              string     `json:"id"`
	SessionID       string     `json:"session_id"`
	TenantID        string     `json:"tenant_id"`
	Name            string     `json:"name"`
	Kind            string     `json:"kind"`
	KeyPrefix       string     `json:"key_prefix"`
	EncryptedSecret string     `json:"encrypted_secret"`
	CreatedBy       string     `json:"created_by"`
	CreatedAt       time.Time  `json:"created_at"`
	DeletedAt       *time.Time `json:"deleted_at,omitempty"`
	DeletedBy       string     `json:"deleted_by,omitempty"`
}

// WebAPIKeyView is the redacted API response view for an encrypted API/MCP key.
type WebAPIKeyView struct {
	ID        string    `json:"id"`
	SessionID string    `json:"session_id"`
	TenantID  string    `json:"tenant_id"`
	Name      string    `json:"name"`
	Kind      string    `json:"kind"`
	KeyPrefix string    `json:"key_prefix"`
	HasSecret bool      `json:"has_secret"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// BootstrapSnapshot is an HMAC-SHA256 signed bootstrap state snapshot for the web app.
type BootstrapSnapshot struct {
	SessionID            string               `json:"session_id"`
	TenantID             string               `json:"tenant_id"`
	ActiveRoute          string               `json:"active_route"`
	Routes               []string             `json:"routes"`
	Preferences          WorkspacePreferences `json:"preferences"`
	OnboardingDone       int                  `json:"onboarding_done"`
	OnboardingTotal      int                  `json:"onboarding_total"`
	APIKeyCount          int                  `json:"api_key_count"`
	DegradedFallbackUsed bool                 `json:"degraded_fallback_used"`
	Version              int                  `json:"version"`
	IssuedAt             time.Time            `json:"issued_at"`
	Digest               string               `json:"digest,omitempty"`
	Signature            string               `json:"signature,omitempty"`
}

// WebWorkspaceSession is persisted in the f38_web_sessions bbolt bucket.
type WebWorkspaceSession struct {
	ID                   string               `json:"id"`
	TenantID             string               `json:"tenant_id"`
	EventType            string               `json:"event_type"`
	ActiveRoute          string               `json:"active_route"`
	Routes               []string             `json:"routes"`
	Preferences          WorkspacePreferences `json:"preferences"`
	Onboarding           []OnboardingItem     `json:"onboarding"`
	APIKeyCount          int                  `json:"api_key_count"`
	HydrationProbeURL    string               `json:"hydration_probe_url,omitempty"`
	DegradedFallbackUsed bool                 `json:"degraded_fallback_used"`
	LastProbeCode        string               `json:"last_probe_code,omitempty"`
	LastProbeAt          *time.Time           `json:"last_probe_at,omitempty"`
	SnapshotDigest       string               `json:"snapshot_digest"`
	SnapshotSignature    string               `json:"snapshot_signature"`
	Snapshot             *BootstrapSnapshot   `json:"snapshot,omitempty"`
	Version              int                  `json:"version"`
	CreatedBy            string               `json:"created_by"`
	UpdatedBy            string               `json:"updated_by"`
	CreatedAt            time.Time            `json:"created_at"`
	UpdatedAt            time.Time            `json:"updated_at"`
	DeletedAt            *time.Time           `json:"deleted_at,omitempty"`
	DeletedBy            string               `json:"deleted_by,omitempty"`
}

type apiKeyInput struct {
	ID     string `json:"id,omitempty"`
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Secret string `json:"secret"`
}

type createSessionRequest struct {
	ID                string                `json:"id,omitempty"`
	ActiveRoute       string                `json:"active_route,omitempty"`
	Preferences       *WorkspacePreferences `json:"preferences,omitempty"`
	Onboarding        []OnboardingItem      `json:"onboarding,omitempty"`
	HydrationProbeURL string                `json:"hydration_probe_url,omitempty"`
	APIKeys           []apiKeyInput         `json:"api_keys,omitempty"`
}

type patchSessionRequest struct {
	Version           *int                  `json:"version"`
	ActiveRoute       *string               `json:"active_route,omitempty"`
	Preferences       *WorkspacePreferences `json:"preferences,omitempty"`
	Onboarding        []OnboardingItem      `json:"onboarding,omitempty"`
	HydrationProbeURL *string               `json:"hydration_probe_url,omitempty"`
}

type probeResponse struct {
	SessionID            string              `json:"session_id"`
	TenantID             string              `json:"tenant_id"`
	DegradedFallbackUsed bool                `json:"degraded_fallback_used"`
	FallbackCode         string              `json:"fallback_code,omitempty"`
	ProbeStatus          int                 `json:"probe_status,omitempty"`
	Session              WebWorkspaceSession `json:"session"`
}

// NewService constructs a new R28-F38 service and initializes its bbolt buckets.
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

	var encKey []byte
	if len(cfg.EncryptionKey) > 0 {
		if len(cfg.EncryptionKey) != 32 {
			return nil, errors.New("encryption key must be 32 bytes")
		}
		encKey = make([]byte, 32)
		copy(encKey, cfg.EncryptionKey)
	} else {
		derived, err := crypto.DerivePurposeKey(cfg.HMACKey, "f38:web-api-key-encryption")
		if err != nil {
			return nil, fmt.Errorf("f38: derive encryption key: %w", err)
		}
		encKey = derived
	}

	if err := cfg.DB.Update(func(tx *bbolt.Tx) error {
		if _, err := tx.CreateBucketIfNotExists(sessionsBucket); err != nil {
			return err
		}
		_, err := tx.CreateBucketIfNotExists(apiKeysBucket)
		return err
	}); err != nil {
		return nil, fmt.Errorf("init f38 buckets: %w", err)
	}

	idem := cfg.Idempotency
	if idem == nil {
		var ierr error
		idem, ierr = idempotency.NewStore(cfg.DB)
		if ierr != nil {
			return nil, fmt.Errorf("f38: init idempotency: %w", ierr)
		}
	}
	limiter := cfg.Limiter
	if limiter == nil {
		limiter = ratelimit.NewLimiter(20, 40)
	}
	client := cfg.HTTPClient
	if client == nil {
		client = resilienthttp.NewClient(resilienthttp.Config{
			ProviderCode:         ErrCodeProviderUnavailable,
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

	hmacCopy := make([]byte, len(cfg.HMACKey))
	copy(hmacCopy, cfg.HMACKey)

	return &Service{
		db:                   cfg.DB,
		guard:                cfg.Guard,
		hmacKey:              hmacCopy,
		encKey:               encKey,
		idem:                 idem,
		limiter:              limiter,
		client:               client,
		allowLoopbackForTest: cfg.AllowLoopbackForTest,
		now:                  nowFn,
	}, nil
}

// RegisterRoutes mounts both the canonical route and alias route on mux.
func (s *Service) RegisterRoutes(mux *http.ServeMux) {
	h := s.Handler()
	mux.Handle(CanonicalRoute, h)
	mux.Handle(CanonicalRoute+"/", h)
	mux.Handle(AliasRoute, h)
	mux.Handle(AliasRoute+"/", h)
}

// Handler returns the auth-protected HTTP handler for R28-F38.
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
	case len(parts) == 2 && parts[1] == "snapshot" && r.Method == http.MethodGet:
		s.handleSnapshot(w, r, p, parts[0])
	case len(parts) == 2 && parts[1] == "probe" && r.Method == http.MethodPost:
		s.handleProbe(w, r, p, parts[0])
	case len(parts) == 2 && parts[1] == "keys" && r.Method == http.MethodPost:
		s.handleCreateKey(w, r, p, parts[0])
	case len(parts) == 2 && parts[1] == "keys" && r.Method == http.MethodGet:
		s.handleListKeys(w, r, p, parts[0])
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
		rec, found, err := s.idem.Lookup(p.TenantID, "f38:create", idemKey, rawBody)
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

	var req createSessionRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON request body")
		return
	}

	activeRoute := strings.TrimSpace(req.ActiveRoute)
	if activeRoute == "" {
		activeRoute = "/overview"
	}
	if !isValidRoute(activeRoute) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_ROUTE", fmt.Sprintf("unsupported route %q", activeRoute))
		return
	}

	prefs := defaultPreferences()
	if req.Preferences != nil {
		prefs = mergePreferences(prefs, *req.Preferences)
		if !isValidRoute(prefs.DefaultRoute) {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_ROUTE", fmt.Sprintf("unsupported default_route %q", prefs.DefaultRoute))
			return
		}
	}

	onboarding := req.Onboarding
	if len(onboarding) == 0 {
		onboarding = defaultOnboarding()
	}

	if strings.TrimSpace(req.HydrationProbeURL) != "" {
		if err := s.validateProbeURL(req.HydrationProbeURL); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	now := s.now().UTC()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("websess-%d-%d", now.UnixNano(), s.seq.Add(1))
	}

	preparedKeys := make([]WebAPIKeyRecord, 0, len(req.APIKeys))
	for _, k := range req.APIKeys {
		rec, err := s.buildEncryptedKeyRecord(p, id, k, now)
		if err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_API_KEY", err.Error())
			return
		}
		preparedKeys = append(preparedKeys, rec)
	}

	sess := WebWorkspaceSession{
		ID:                id,
		TenantID:          p.TenantID,
		EventType:         CloudEventType,
		ActiveRoute:       activeRoute,
		Routes:            copyRoutes(),
		Preferences:       prefs,
		Onboarding:        onboarding,
		APIKeyCount:       len(preparedKeys),
		HydrationProbeURL: strings.TrimSpace(req.HydrationProbeURL),
		Version:           1,
		CreatedBy:         p.ActorID,
		UpdatedBy:         p.ActorID,
		CreatedAt:         now,
		UpdatedAt:         now,
	}

	snap, err := s.signSnapshot(&sess, now)
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "SIGNING_FAILED", "failed to sign bootstrap snapshot")
		return
	}
	sess.SnapshotDigest = snap.Digest
	sess.SnapshotSignature = snap.Signature
	sess.Snapshot = snap

	err = s.db.Update(func(tx *bbolt.Tx) error {
		sb := tx.Bucket(sessionsBucket)
		if raw := sb.Get([]byte(id)); raw != nil {
			var existing WebWorkspaceSession
			if err := json.Unmarshal(raw, &existing); err == nil {
				if existing.DeletedAt != nil {
					return errSessionTombstoned
				}
				return errors.New("workspace session id already exists")
			}
		}
		buf, err := json.Marshal(sess)
		if err != nil {
			return err
		}
		if err := sb.Put([]byte(id), buf); err != nil {
			return err
		}
		kb := tx.Bucket(apiKeysBucket)
		for _, rec := range preparedKeys {
			kbuf, err := json.Marshal(rec)
			if err != nil {
				return err
			}
			if err := kb.Put([]byte(rec.ID), kbuf); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, errSessionTombstoned) {
			auth.WriteJSONError(w, http.StatusConflict, "SESSION_TOMBSTONED", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusConflict, "SESSION_EXISTS", err.Error())
		return
	}

	respBytes, _ := json.Marshal(sess)
	if idemKey != "" {
		_ = s.idem.Save(p.TenantID, "f38:create", idemKey, rawBody, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) handleList(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	items := make([]WebWorkspaceSession, 0)
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(sessionsBucket)
		return b.ForEach(func(_, v []byte) error {
			var sess WebWorkspaceSession
			if err := json.Unmarshal(v, &sess); err != nil {
				return nil
			}
			if sess.TenantID != p.TenantID || sess.DeletedAt != nil {
				return nil
			}
			items = append(items, sess)
			return nil
		})
	})
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "READ_FAILED", "failed to list workspace sessions")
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
	sess, err := s.getTenantSession(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "workspace session not found")
		return
	}
	writeJSON(w, http.StatusOK, sess)
}

func (s *Service) handlePatch(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	rawBody, err := readBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}

	var req patchSessionRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON request body")
		return
	}
	if req.Version == nil || *req.Version < 1 {
		auth.WriteJSONError(w, http.StatusBadRequest, "VERSION_REQUIRED", "positive version is required for optimistic locking")
		return
	}
	if req.ActiveRoute != nil && !isValidRoute(*req.ActiveRoute) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_ROUTE", fmt.Sprintf("unsupported route %q", *req.ActiveRoute))
		return
	}
	if req.Preferences != nil && strings.TrimSpace(req.Preferences.DefaultRoute) != "" && !isValidRoute(req.Preferences.DefaultRoute) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_ROUTE", fmt.Sprintf("unsupported default_route %q", req.Preferences.DefaultRoute))
		return
	}
	if req.HydrationProbeURL != nil && strings.TrimSpace(*req.HydrationProbeURL) != "" {
		if err := s.validateProbeURL(*req.HydrationProbeURL); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	now := s.now().UTC()
	var updated WebWorkspaceSession
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(sessionsBucket)
		raw := b.Get([]byte(id))
		if raw == nil {
			return errNotFound
		}
		var existing WebWorkspaceSession
		if err := json.Unmarshal(raw, &existing); err != nil {
			return errNotFound
		}
		if existing.TenantID != p.TenantID || existing.DeletedAt != nil {
			return errNotFound
		}
		if existing.Version != *req.Version {
			return errVersionConflict
		}

		if req.ActiveRoute != nil {
			existing.ActiveRoute = strings.TrimSpace(*req.ActiveRoute)
		}
		if req.Preferences != nil {
			existing.Preferences = mergePreferences(existing.Preferences, *req.Preferences)
		}
		if req.Onboarding != nil {
			existing.Onboarding = req.Onboarding
		}
		if req.HydrationProbeURL != nil {
			existing.HydrationProbeURL = strings.TrimSpace(*req.HydrationProbeURL)
		}

		existing.Routes = copyRoutes()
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
		updated = existing
		return nil
	})
	if err != nil {
		switch {
		case errors.Is(err, errNotFound):
			auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "workspace session not found")
		case errors.Is(err, errVersionConflict):
			auth.WriteJSONError(w, http.StatusConflict, "VERSION_CONFLICT", err.Error())
		case errors.Is(err, errInvalidRequest):
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		default:
			auth.WriteJSONError(w, http.StatusInternalServerError, "UPDATE_FAILED", "failed to update workspace session")
		}
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Service) handleDelete(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	now := s.now().UTC()
	var deletedVersion int
	var cascadedKeys int
	err := s.db.Update(func(tx *bbolt.Tx) error {
		sb := tx.Bucket(sessionsBucket)
		raw := sb.Get([]byte(id))
		if raw == nil {
			return errNotFound
		}
		var existing WebWorkspaceSession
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
		if err := sb.Put([]byte(id), buf); err != nil {
			return err
		}

		// Cascade soft-delete to all associated encrypted API/MCP keys.
		kb := tx.Bucket(apiKeysBucket)
		var toUpdate []WebAPIKeyRecord
		if err := kb.ForEach(func(_, v []byte) error {
			var krec WebAPIKeyRecord
			if err := json.Unmarshal(v, &krec); err != nil {
				return nil
			}
			if krec.TenantID == p.TenantID && krec.SessionID == id && krec.DeletedAt == nil {
				krec.DeletedAt = &now
				krec.DeletedBy = p.ActorID
				toUpdate = append(toUpdate, krec)
			}
			return nil
		}); err != nil {
			return err
		}
		for _, krec := range toUpdate {
			kbuf, err := json.Marshal(krec)
			if err != nil {
				return err
			}
			if err := kb.Put([]byte(krec.ID), kbuf); err != nil {
				return err
			}
			cascadedKeys++
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, errNotFound) {
			auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "workspace session not found")
			return
		}
		auth.WriteJSONError(w, http.StatusInternalServerError, "DELETE_FAILED", "failed to soft-delete workspace session")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":            id,
		"deleted":       true,
		"deleted_at":    now,
		"version":       deletedVersion,
		"cascaded_keys": cascadedKeys,
	})
}

func (s *Service) handleSnapshot(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	sess, err := s.getTenantSession(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "workspace session not found")
		return
	}
	snap, err := s.signSnapshot(&sess, s.now().UTC())
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "SIGNING_FAILED", "failed to sign bootstrap snapshot")
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Service) handleProbe(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	sess, err := s.getTenantSession(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "workspace session not found")
		return
	}
	if strings.TrimSpace(sess.HydrationProbeURL) == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "MISSING_PROBE_URL", "hydration_probe_url is not configured for this session")
		return
	}
	if err := s.validateProbeURL(sess.HydrationProbeURL); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
		return
	}

	probeReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, sess.HydrationProbeURL, nil)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
		return
	}
	probeReq.Header.Set("User-Agent", "vipro-vpn-f38-hydration-probe/1.0")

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
	var updated WebWorkspaceSession
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(sessionsBucket)
		raw := b.Get([]byte(id))
		if raw == nil {
			return errNotFound
		}
		var existing WebWorkspaceSession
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
		updated = existing
		return nil
	})
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "PROBE_PERSIST_FAILED", "failed to persist probe result")
		return
	}

	writeJSON(w, http.StatusOK, probeResponse{
		SessionID:            updated.ID,
		TenantID:             updated.TenantID,
		DegradedFallbackUsed: degraded,
		FallbackCode:         fallbackCode,
		ProbeStatus:          probeStatus,
		Session:              updated,
	})
}

func (s *Service) handleCreateKey(w http.ResponseWriter, r *http.Request, p auth.Principal, sessionID string) {
	rawBody, err := readBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	var req apiKeyInput
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON request body")
		return
	}

	now := s.now().UTC()
	rec, err := s.buildEncryptedKeyRecord(p, sessionID, req, now)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_API_KEY", err.Error())
		return
	}

	err = s.db.Update(func(tx *bbolt.Tx) error {
		sb := tx.Bucket(sessionsBucket)
		raw := sb.Get([]byte(sessionID))
		if raw == nil {
			return errNotFound
		}
		var sess WebWorkspaceSession
		if err := json.Unmarshal(raw, &sess); err != nil {
			return errNotFound
		}
		if sess.TenantID != p.TenantID || sess.DeletedAt != nil {
			return errNotFound
		}

		kb := tx.Bucket(apiKeysBucket)
		if kb.Get([]byte(rec.ID)) != nil {
			return errors.New("api key id already exists")
		}
		kbuf, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		if err := kb.Put([]byte(rec.ID), kbuf); err != nil {
			return err
		}

		sess.APIKeyCount++
		sess.Version++
		sess.UpdatedBy = p.ActorID
		sess.UpdatedAt = now
		snap, err := s.signSnapshot(&sess, now)
		if err != nil {
			return err
		}
		sess.SnapshotDigest = snap.Digest
		sess.SnapshotSignature = snap.Signature
		sess.Snapshot = snap

		sbuf, err := json.Marshal(sess)
		if err != nil {
			return err
		}
		return sb.Put([]byte(sessionID), sbuf)
	})
	if err != nil {
		if errors.Is(err, errNotFound) {
			auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "workspace session not found")
			return
		}
		auth.WriteJSONError(w, http.StatusConflict, "KEY_EXISTS", err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, toAPIKeyView(rec))
}

func (s *Service) handleListKeys(w http.ResponseWriter, r *http.Request, p auth.Principal, sessionID string) {
	if _, err := s.getTenantSession(p.TenantID, sessionID); err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "workspace session not found")
		return
	}

	views := make([]WebAPIKeyView, 0)
	err := s.db.View(func(tx *bbolt.Tx) error {
		kb := tx.Bucket(apiKeysBucket)
		return kb.ForEach(func(_, v []byte) error {
			var rec WebAPIKeyRecord
			if err := json.Unmarshal(v, &rec); err != nil {
				return nil
			}
			if rec.TenantID != p.TenantID || rec.SessionID != sessionID || rec.DeletedAt != nil {
				return nil
			}
			views = append(views, toAPIKeyView(rec))
			return nil
		})
	})
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "READ_FAILED", "failed to list api keys")
		return
	}
	sort.Slice(views, func(i, j int) bool {
		return views[i].ID < views[j].ID
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"items": views,
		"count": len(views),
	})
}

// DecryptAPIKeySecret decrypts the stored AES-256-GCM secret for a tenant's active API/MCP key.
func (s *Service) DecryptAPIKeySecret(tenantID, sessionID, keyID string) (string, error) {
	var rec WebAPIKeyRecord
	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(apiKeysBucket).Get([]byte(keyID))
		if raw == nil {
			return errNotFound
		}
		if err := json.Unmarshal(raw, &rec); err != nil {
			return errNotFound
		}
		if rec.TenantID != tenantID || rec.SessionID != sessionID || rec.DeletedAt != nil {
			return errNotFound
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	aad := []byte(fmt.Sprintf("%s:%s:%s", rec.TenantID, rec.SessionID, rec.ID))
	plain, err := crypto.DecryptAESGCM(s.encKey, rec.EncryptedSecret, aad)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// VerifySnapshotSignature verifies a BootstrapSnapshot's HMAC-SHA256 signature in constant time.
func (s *Service) VerifySnapshotSignature(snap BootstrapSnapshot) bool {
	if snap.Signature == "" {
		return false
	}
	payload, err := canonicalSnapshotBytes(snap)
	if err != nil {
		return false
	}
	return crypto.VerifyHMACSHA256(s.hmacKey, payload, snap.Signature)
}

func (s *Service) signSnapshot(sess *WebWorkspaceSession, issuedAt time.Time) (*BootstrapSnapshot, error) {
	done := 0
	for _, item := range sess.Onboarding {
		if item.Completed {
			done++
		}
	}
	snap := BootstrapSnapshot{
		SessionID:            sess.ID,
		TenantID:             sess.TenantID,
		ActiveRoute:          sess.ActiveRoute,
		Routes:               copyRoutes(),
		Preferences:          sess.Preferences,
		OnboardingDone:       done,
		OnboardingTotal:      len(sess.Onboarding),
		APIKeyCount:          sess.APIKeyCount,
		DegradedFallbackUsed: sess.DegradedFallbackUsed,
		Version:              sess.Version,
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

func canonicalSnapshotBytes(snap BootstrapSnapshot) ([]byte, error) {
	clean := BootstrapSnapshot{
		SessionID:            snap.SessionID,
		TenantID:             snap.TenantID,
		ActiveRoute:          snap.ActiveRoute,
		Routes:               snap.Routes,
		Preferences:          snap.Preferences,
		OnboardingDone:       snap.OnboardingDone,
		OnboardingTotal:      snap.OnboardingTotal,
		APIKeyCount:          snap.APIKeyCount,
		DegradedFallbackUsed: snap.DegradedFallbackUsed,
		Version:              snap.Version,
		IssuedAt:             snap.IssuedAt.UTC(),
	}
	if clean.Routes == nil {
		clean.Routes = copyRoutes()
	}
	return json.Marshal(clean)
}

func (s *Service) buildEncryptedKeyRecord(p auth.Principal, sessionID string, in apiKeyInput, now time.Time) (WebAPIKeyRecord, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return WebAPIKeyRecord{}, errors.New("api key name is required")
	}
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	if kind == "" {
		kind = "api"
	}
	if kind != "api" && kind != "mcp" {
		return WebAPIKeyRecord{}, errors.New("api key kind must be api or mcp")
	}
	secret := in.Secret
	if len(secret) < 8 {
		return WebAPIKeyRecord{}, errors.New("api key secret must be at least 8 characters")
	}

	keyID := strings.TrimSpace(in.ID)
	if keyID == "" {
		keyID = fmt.Sprintf("key-%d-%d", now.UnixNano(), s.seq.Add(1))
	}
	prefixLen := 4
	if len(secret) < prefixLen {
		prefixLen = len(secret)
	}
	aad := []byte(fmt.Sprintf("%s:%s:%s", p.TenantID, sessionID, keyID))
	sealed, err := crypto.EncryptAESGCM(s.encKey, []byte(secret), aad)
	if err != nil {
		return WebAPIKeyRecord{}, fmt.Errorf("encrypt api key secret: %w", err)
	}

	return WebAPIKeyRecord{
		ID:              keyID,
		SessionID:       sessionID,
		TenantID:        p.TenantID,
		Name:            name,
		Kind:            kind,
		KeyPrefix:       secret[:prefixLen],
		EncryptedSecret: sealed,
		CreatedBy:       p.ActorID,
		CreatedAt:       now,
	}, nil
}

func (s *Service) getTenantSession(tenantID, id string) (WebWorkspaceSession, error) {
	var sess WebWorkspaceSession
	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(sessionsBucket).Get([]byte(id))
		if raw == nil {
			return errNotFound
		}
		if err := json.Unmarshal(raw, &sess); err != nil {
			return errNotFound
		}
		if sess.TenantID != tenantID || sess.DeletedAt != nil {
			return errNotFound
		}
		return nil
	})
	return sess, err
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
	if !s.allowLoopbackForTest && (strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".local")) {
		return errors.New("loopback or local probe URL rejected")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() && s.allowLoopbackForTest {
			return nil
		}
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
			return errors.New("probe URL targets disallowed internal or link-local address")
		}
		if ip4 := ip.To4(); ip4 != nil {
			if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
				return errors.New("probe URL targets disallowed CGNAT address")
			}
			if ip4[0] == 169 && ip4[1] == 254 {
				return errors.New("probe URL targets disallowed metadata address")
			}
		}
	}
	return nil
}

func toAPIKeyView(rec WebAPIKeyRecord) WebAPIKeyView {
	return WebAPIKeyView{
		ID:        rec.ID,
		SessionID: rec.SessionID,
		TenantID:  rec.TenantID,
		Name:      rec.Name,
		Kind:      rec.Kind,
		KeyPrefix: rec.KeyPrefix,
		HasSecret: rec.EncryptedSecret != "",
		CreatedBy: rec.CreatedBy,
		CreatedAt: rec.CreatedAt,
	}
}

func copyRoutes() []string {
	out := make([]string, len(supportedRoutes))
	copy(out, supportedRoutes)
	return out
}

func isValidRoute(route string) bool {
	route = strings.TrimSpace(route)
	for _, r := range supportedRoutes {
		if route == r {
			return true
		}
	}
	return false
}

func defaultPreferences() WorkspacePreferences {
	return WorkspacePreferences{
		Theme:        "system",
		DefaultRoute: "/overview",
		Timezone:     "UTC",
		CompactMode:  false,
		Locale:       "en-US",
	}
}

func mergePreferences(base, override WorkspacePreferences) WorkspacePreferences {
	if strings.TrimSpace(override.Theme) != "" {
		base.Theme = strings.TrimSpace(override.Theme)
	}
	if strings.TrimSpace(override.DefaultRoute) != "" {
		base.DefaultRoute = strings.TrimSpace(override.DefaultRoute)
	}
	if strings.TrimSpace(override.Timezone) != "" {
		base.Timezone = strings.TrimSpace(override.Timezone)
	}
	if strings.TrimSpace(override.Locale) != "" {
		base.Locale = strings.TrimSpace(override.Locale)
	}
	base.CompactMode = override.CompactMode
	return base
}

func defaultOnboarding() []OnboardingItem {
	return []OnboardingItem{
		{ID: "verify-overview", Title: "Review overview dashboard", Completed: false},
		{ID: "enroll-node", Title: "Enroll first fleet node", Completed: false},
		{ID: "configure-policy", Title: "Configure access policy", Completed: false},
	}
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
