package f34_offline_pwa

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/resilienthttp"
	"go.etcd.io/bbolt"
)

const (
	// FeatureID identifies the R28 capability implemented by this package.
	FeatureID = "R28-F34"
	// ServiceTier classifies this feature within the control plane.
	ServiceTier = "Core-Unique"
	// APIVersion is the internal contract version for F34.
	APIVersion = "internal.core.v1"
	// CloudEventType is the canonical CloudEvent type emitted on PWA sync and push state changes.
	CloudEventType = "com.aether.r28.offline_first_responsive_pwa_push_alerts.v1"
	// ProviderCode is the resilient HTTP provider code for Web Push relay dispatch.
	ProviderCode = "CORE34"

	// CanonicalRoute is the primary HTTP route for offline-first PWA sync cursor and push alert operations.
	CanonicalRoute = "/api/v2/vipro_vpn/offline-first-responsive-pwa-push-alerts"
	// AliasRoute is the shorthand HTTP alias for offline-first PWA sync cursor and push alert operations.
	AliasRoute = "/api/v2/mobile/pwa"

	// DegradedReasonProviderUnavailable is returned when offline push relay fallback is engaged.
	DegradedReasonProviderUnavailable = "CORE34_PROVIDER_UNAVAILABLE"

	idempotencyScopeCreate = "f34:cursor:create"
	idempotencyScopeUpdate = "f34:cursor:advance"
	pushKeyPurpose         = "f34:webpush:vapid:v1"
	pushKeyVersion         = "v1"
	maxBodyBytes           = 1 << 20 // 1 MiB
	defaultRatePerSec      = 20.0
	defaultBurst           = 40
)

var (
	bucketCursors           = []byte("f34_sync_cursors")
	bucketPushSubscriptions = []byte("f34_push_subscriptions")
	bucketPushQueue         = []byte("f34_push_queue")
	bucketEvents            = []byte("f34_events")
	bucketSeqCounters       = []byte("f34_seq_counters")

	writeRoles = []string{"admin", "operator", "mobile_sync"}
	readRoles  = []string{"admin", "operator", "mobile_sync", "viewer", "auditor"}

	errNotFound        = errors.New("sync cursor not found")
	errVersionConflict = errors.New("optimistic lock version conflict")
	errDeleted         = errors.New("sync cursor is deleted")
)

// Config configures the F34 offline-first PWA sync & push alert service.
type Config struct {
	DB                   *bbolt.DB
	Guard                *auth.Guard
	MasterKey            []byte
	RateLimitPerSec      float64
	RateLimitBurst       int
	AllowLoopbackForTest bool
	Now                  func() time.Time
}

// Service implements R28-F34 offline-first PWA sync cursors and encrypted Web Push alerts.
type Service struct {
	db                   *bbolt.DB
	guard                *auth.Guard
	pushKey              []byte
	idempotency          *idempotency.Store
	limiter              *ratelimit.Limiter
	httpClient           *resilienthttp.Client
	allowLoopbackForTest bool
	now                  func() time.Time
}

// SyncCursorRecord is the persisted bbolt representation of a device sync cursor.
type SyncCursorRecord struct {
	ID                   string     `json:"id"`
	TenantID             string     `json:"tenant_id"`
	ActorID              string     `json:"actor_id"`
	DeviceID             string     `json:"device_id"`
	Platform             string     `json:"platform"`
	StorageBackend       string     `json:"storage_backend"`
	OPFSCursor           string     `json:"opfs_cursor"`
	IndexedDBCursor      string     `json:"indexeddb_cursor"`
	MonotonicSeq         uint64     `json:"monotonic_seq"`
	Version              uint64     `json:"version"`
	SyncStatus           string     `json:"sync_status"`
	DegradedFallbackUsed bool       `json:"degraded_fallback_used"`
	DegradedReason       string     `json:"degraded_reason,omitempty"`
	PushRegistered       bool       `json:"push_registered"`
	LastSyncedAt         time.Time  `json:"last_synced_at"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
	DeletedAt            *time.Time `json:"deleted_at,omitempty"`
}

// PushSubscriptionRecord stores AES-256-GCM encrypted Web Push VAPID keys at rest.
type PushSubscriptionRecord struct {
	ID                   string     `json:"id"`
	CursorID             string     `json:"cursor_id"`
	TenantID             string     `json:"tenant_id"`
	DeviceID             string     `json:"device_id"`
	EndpointURL          string     `json:"endpoint_url"`
	P256DHCiphertext     string     `json:"p256dh_ciphertext"`
	AuthCiphertext       string     `json:"auth_ciphertext"`
	KeyVersion           string     `json:"key_version"`
	LastDispatchStatus   string     `json:"last_dispatch_status"`
	LastDispatchAt       *time.Time `json:"last_dispatch_at,omitempty"`
	DegradedFallbackUsed bool       `json:"degraded_fallback_used"`
	DegradedReason       string     `json:"degraded_reason,omitempty"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
	DeletedAt            *time.Time `json:"deleted_at,omitempty"`
}

// QueuedPushAlert represents a push alert persisted offline when the relay is unavailable.
type QueuedPushAlert struct {
	ID           string    `json:"id"`
	TenantID     string    `json:"tenant_id"`
	CursorID     string    `json:"cursor_id"`
	DeviceID     string    `json:"device_id"`
	EndpointURL  string    `json:"endpoint_url"`
	MonotonicSeq uint64    `json:"monotonic_seq"`
	EventType    string    `json:"event_type"`
	Reason       string    `json:"reason"`
	QueuedAt     time.Time `json:"queued_at"`
}

// CloudEvent captures an emitted R28-F34 domain event.
type CloudEvent struct {
	SpecVersion string    `json:"specversion"`
	ID          string    `json:"id"`
	Source      string    `json:"source"`
	Type        string    `json:"type"`
	Subject     string    `json:"subject"`
	Time        time.Time `json:"time"`
	TenantID    string    `json:"tenant_id"`
	ActorID     string    `json:"actor_id"`
	Action      string    `json:"action"`
	Seq         uint64    `json:"seq"`
	Version     uint64    `json:"version"`
}

// PushSubscriptionView exposes non-secret push subscription metadata in API responses.
type PushSubscriptionView struct {
	ID                   string     `json:"id"`
	EndpointURL          string     `json:"endpoint_url"`
	KeyVersion           string     `json:"key_version"`
	KeysEncrypted        bool       `json:"keys_encrypted"`
	LastDispatchStatus   string     `json:"last_dispatch_status"`
	LastDispatchAt       *time.Time `json:"last_dispatch_at,omitempty"`
	DegradedFallbackUsed bool       `json:"degraded_fallback_used"`
	DegradedReason       string     `json:"degraded_reason,omitempty"`
}

// CursorResponse is the JSON API representation of a sync cursor and its push metadata.
type CursorResponse struct {
	FeatureID            string                `json:"feature_id"`
	APIVersion           string                `json:"api_version"`
	EventType            string                `json:"event_type"`
	Cursor               SyncCursorRecord      `json:"cursor"`
	PushSubscription     *PushSubscriptionView `json:"push_subscription,omitempty"`
	DegradedFallbackUsed bool                  `json:"degraded_fallback_used"`
	DegradedReason       string                `json:"degraded_reason,omitempty"`
}

// ListCursorsResponse wraps a tenant-scoped list of sync cursors.
type ListCursorsResponse struct {
	FeatureID  string           `json:"feature_id"`
	APIVersion string           `json:"api_version"`
	Items      []CursorResponse `json:"items"`
	Count      int              `json:"count"`
}

type registerRequest struct {
	DeviceID        string `json:"device_id"`
	Platform        string `json:"platform"`
	StorageBackend  string `json:"storage_backend"`
	OPFSCursor      string `json:"opfs_cursor"`
	IndexedDBCursor string `json:"indexeddb_cursor"`
	PushEndpoint    string `json:"push_endpoint"`
	VAPIDP256DH     string `json:"vapid_p256dh"`
	VAPIDAuth       string `json:"vapid_auth"`
	NotifyOnCreate  bool   `json:"notify_on_create"`
}

type advanceCursorRequest struct {
	Version         *uint64 `json:"version"`
	OPFSCursor      *string `json:"opfs_cursor"`
	IndexedDBCursor *string `json:"indexeddb_cursor"`
	StorageBackend  *string `json:"storage_backend"`
	NotifyPush      bool    `json:"notify_push"`
}

// NewService validates configuration, derives encryption keys, initializes bbolt buckets, and constructs Service.
func NewService(cfg Config) (*Service, error) {
	if cfg.DB == nil {
		return nil, errors.New("bbolt db is required")
	}
	if cfg.Guard == nil {
		return nil, errors.New("auth guard is required")
	}
	if len(cfg.MasterKey) < 32 {
		return nil, errors.New("master key must be at least 32 bytes")
	}

	pushKey, err := crypto.DerivePurposeKey(cfg.MasterKey, pushKeyPurpose)
	if err != nil {
		return nil, fmt.Errorf("derive push encryption key: %w", err)
	}

	err = cfg.DB.Update(func(tx *bbolt.Tx) error {
		buckets := [][]byte{
			bucketCursors,
			bucketPushSubscriptions,
			bucketPushQueue,
			bucketEvents,
			bucketSeqCounters,
		}
		for _, b := range buckets {
			if _, berr := tx.CreateBucketIfNotExists(b); berr != nil {
				return berr
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("init f34 buckets: %w", err)
	}

	rate := cfg.RateLimitPerSec
	if rate <= 0 {
		rate = defaultRatePerSec
	}
	burst := cfg.RateLimitBurst
	if burst <= 0 {
		burst = defaultBurst
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	client := resilienthttp.NewClient(resilienthttp.Config{
		ProviderCode:         ProviderCode,
		ConnectTimeout:       1500 * time.Millisecond,
		RequestTimeout:       5 * time.Second,
		MaxRetries:           3,
		FailureLimit:         5,
		Window:               30 * time.Second,
		BaseBackoff:          40 * time.Millisecond,
		AllowLoopbackForTest: cfg.AllowLoopbackForTest,
	})

	idemStore, err := idempotency.NewStore(cfg.DB)
	if err != nil {
		return nil, fmt.Errorf("init idempotency store: %w", err)
	}

	return &Service{
		db:                   cfg.DB,
		guard:                cfg.Guard,
		pushKey:              pushKey,
		idempotency:          idemStore,
		limiter:              ratelimit.NewLimiter(rate, burst),
		httpClient:           client,
		allowLoopbackForTest: cfg.AllowLoopbackForTest,
		now:                  nowFn,
	}, nil
}

// RegisterRoutes mounts both canonical and alias routes on mux with strict RBAC middleware.
func (s *Service) RegisterRoutes(mux *http.ServeMux) {
	bases := []string{CanonicalRoute, AliasRoute}
	for _, base := range bases {
		mux.Handle(base, s.methodRouter())
		mux.Handle(base+"/", s.methodRouter())
	}
}

func (s *Service) methodRouter() http.Handler {
	readHandler := s.guard.Middleware(readRoles, http.HandlerFunc(s.dispatch))
	writeHandler := s.guard.Middleware(writeRoles, http.HandlerFunc(s.dispatch))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		switch r.Method {
		case http.MethodGet:
			readHandler.ServeHTTP(w, r)
		case http.MethodPost, http.MethodPatch, http.MethodDelete:
			writeHandler.ServeHTTP(w, r)
		default:
			auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		}
	})
}

func (s *Service) dispatch(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")

	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok || strings.TrimSpace(principal.TenantID) == "" {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}

	if allowed, retryAfter := s.limiter.Allow(principal.TenantID); !allowed {
		secs := int(retryAfter.Seconds())
		if secs < 1 {
			secs = 1
		}
		w.Header().Set("Retry-After", fmt.Sprintf("%d", secs))
		auth.WriteJSONError(w, http.StatusTooManyRequests, "RATE_LIMITED", "tenant rate limit exceeded")
		return
	}

	id, valid := parseResourceID(r.URL.Path)
	if !valid {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "route not found")
		return
	}

	switch r.Method {
	case http.MethodPost:
		if id != "" {
			auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "POST is only allowed on collection route")
			return
		}
		s.handleCreate(w, r, principal)
	case http.MethodGet:
		if id == "" {
			s.handleList(w, r, principal)
			return
		}
		s.handleGet(w, r, principal, id)
	case http.MethodPatch:
		if id == "" {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_ID", "cursor id is required for PATCH")
			return
		}
		s.handleAdvance(w, r, principal, id)
	case http.MethodDelete:
		if id == "" {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_ID", "cursor id is required for DELETE")
			return
		}
		s.handleDelete(w, r, principal, id)
	default:
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
	}
}

func parseResourceID(path string) (string, bool) {
	bases := []string{CanonicalRoute, AliasRoute}
	for _, base := range bases {
		if path == base || path == base+"/" {
			return "", true
		}
		prefix := base + "/"
		if strings.HasPrefix(path, prefix) {
			rest := strings.TrimPrefix(path, prefix)
			rest = strings.TrimSuffix(rest, "/")
			if rest == "" {
				return "", true
			}
			if strings.Contains(rest, "/") {
				return "", false
			}
			return rest, true
		}
	}
	return "", false
}

func (s *Service) handleCreate(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	body, err := readLimitedBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}

	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idemKey != "" {
		rec, found, lerr := s.idempotency.Lookup(p.TenantID, idempotencyScopeCreate, idemKey, body)
		if lerr != nil {
			auth.WriteJSONError(w, http.StatusConflict, "IDEMPOTENCY_CONFLICT", lerr.Error())
			return
		}
		if found {
			writeRawJSON(w, rec.StatusCode, rec.ResponseBody)
			return
		}
	}

	var req registerRequest
	if err := json.Unmarshal(body, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON request body")
		return
	}

	req.DeviceID = strings.TrimSpace(req.DeviceID)
	req.Platform = strings.TrimSpace(req.Platform)
	req.StorageBackend = strings.ToLower(strings.TrimSpace(req.StorageBackend))
	req.PushEndpoint = strings.TrimSpace(req.PushEndpoint)
	req.VAPIDP256DH = strings.TrimSpace(req.VAPIDP256DH)
	req.VAPIDAuth = strings.TrimSpace(req.VAPIDAuth)

	if req.DeviceID == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "VALIDATION_ERROR", "device_id is required")
		return
	}
	if req.Platform == "" {
		req.Platform = "web"
	}
	if req.StorageBackend == "" {
		req.StorageBackend = "indexeddb"
	}
	if !isValidBackend(req.StorageBackend) {
		auth.WriteJSONError(w, http.StatusBadRequest, "VALIDATION_ERROR", "storage_backend must be opfs, indexeddb, or hybrid")
		return
	}

	hasPush := req.PushEndpoint != "" || req.VAPIDP256DH != "" || req.VAPIDAuth != ""
	if hasPush {
		if req.PushEndpoint == "" || req.VAPIDP256DH == "" || req.VAPIDAuth == "" {
			auth.WriteJSONError(w, http.StatusBadRequest, "VALIDATION_ERROR", "push_endpoint, vapid_p256dh, and vapid_auth are all required when registering Web Push")
			return
		}
		if err := s.validatePushEndpoint(req.PushEndpoint); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "SSRF_BLOCKED", err.Error())
			return
		}
	}

	now := s.now()
	cursorID := makeResourceID("cur", p.TenantID, req.DeviceID, now)

	var pushRec *PushSubscriptionRecord
	if hasPush {
		p256dhCT, err := crypto.EncryptAESGCM(s.pushKey, []byte(req.VAPIDP256DH), pushAAD(p.TenantID, cursorID, "p256dh"))
		if err != nil {
			auth.WriteJSONError(w, http.StatusInternalServerError, "ENCRYPTION_ERROR", "failed to encrypt vapid_p256dh")
			return
		}
		authCT, err := crypto.EncryptAESGCM(s.pushKey, []byte(req.VAPIDAuth), pushAAD(p.TenantID, cursorID, "auth"))
		if err != nil {
			auth.WriteJSONError(w, http.StatusInternalServerError, "ENCRYPTION_ERROR", "failed to encrypt vapid_auth")
			return
		}
		pushRec = &PushSubscriptionRecord{
			ID:                 makeResourceID("sub", p.TenantID, cursorID, now),
			CursorID:           cursorID,
			TenantID:           p.TenantID,
			DeviceID:           req.DeviceID,
			EndpointURL:        req.PushEndpoint,
			P256DHCiphertext:   p256dhCT,
			AuthCiphertext:     authCT,
			KeyVersion:         pushKeyVersion,
			LastDispatchStatus: "pending",
			CreatedAt:          now,
			UpdatedAt:          now,
		}
	}

	var rec SyncCursorRecord
	err = s.db.Update(func(tx *bbolt.Tx) error {
		seq, serr := nextTenantSeq(tx, p.TenantID)
		if serr != nil {
			return serr
		}
		rec = SyncCursorRecord{
			ID:              cursorID,
			TenantID:        p.TenantID,
			ActorID:         p.ActorID,
			DeviceID:        req.DeviceID,
			Platform:        req.Platform,
			StorageBackend:  req.StorageBackend,
			OPFSCursor:      req.OPFSCursor,
			IndexedDBCursor: req.IndexedDBCursor,
			MonotonicSeq:    seq,
			Version:         1,
			SyncStatus:      "active",
			PushRegistered:  pushRec != nil,
			LastSyncedAt:    now,
			CreatedAt:       now,
			UpdatedAt:       now,
		}

		if err := putJSON(tx.Bucket(bucketCursors), recordKey(p.TenantID, rec.ID), rec); err != nil {
			return err
		}
		if pushRec != nil {
			if err := putJSON(tx.Bucket(bucketPushSubscriptions), recordKey(p.TenantID, pushRec.ID), pushRec); err != nil {
				return err
			}
		}
		return putEvent(tx, p, "cursor.registered", rec.ID, rec.MonotonicSeq, rec.Version, now)
	})
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to persist sync cursor")
		return
	}

	if pushRec != nil && req.NotifyOnCreate {
		s.dispatchPushWithFallback(r.Context(), p.TenantID, &rec, pushRec, "cursor.registered", now)
	}

	resp := buildCursorResponse(rec, pushRec)
	respBytes, err := json.Marshal(resp)
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "MARSHAL_ERROR", "failed to encode response")
		return
	}
	if idemKey != "" {
		_ = s.idempotency.Save(p.TenantID, idempotencyScopeCreate, idemKey, body, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) handleList(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	prefix := []byte(p.TenantID + "|")
	items := make([]CursorResponse, 0)

	err := s.db.View(func(tx *bbolt.Tx) error {
		curBucket := tx.Bucket(bucketCursors)
		subBucket := tx.Bucket(bucketPushSubscriptions)
		subsByCursor := make(map[string]*PushSubscriptionRecord)

		sc := subBucket.Cursor()
		for k, v := sc.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = sc.Next() {
			var sub PushSubscriptionRecord
			if err := json.Unmarshal(v, &sub); err != nil {
				return err
			}
			if sub.TenantID != p.TenantID || sub.DeletedAt != nil {
				continue
			}
			subCopy := sub
			subsByCursor[sub.CursorID] = &subCopy
		}

		cc := curBucket.Cursor()
		for k, v := cc.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = cc.Next() {
			var rec SyncCursorRecord
			if err := json.Unmarshal(v, &rec); err != nil {
				return err
			}
			if rec.TenantID != p.TenantID || rec.DeletedAt != nil {
				continue
			}
			items = append(items, buildCursorResponse(rec, subsByCursor[rec.ID]))
		}
		return nil
	})
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to list sync cursors")
		return
	}

	sort.Slice(items, func(i, j int) bool {
		return items[i].Cursor.MonotonicSeq < items[j].Cursor.MonotonicSeq
	})

	resp := ListCursorsResponse{
		FeatureID:  FeatureID,
		APIVersion: APIVersion,
		Items:      items,
		Count:      len(items),
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Service) handleGet(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	var rec SyncCursorRecord
	var sub *PushSubscriptionRecord

	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(bucketCursors).Get(recordKey(p.TenantID, id))
		if raw == nil {
			return errNotFound
		}
		if err := json.Unmarshal(raw, &rec); err != nil {
			return err
		}
		if rec.TenantID != p.TenantID || rec.DeletedAt != nil {
			return errNotFound
		}
		sub = findActiveSubscription(tx, p.TenantID, rec.ID)
		return nil
	})
	if errors.Is(err, errNotFound) {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "sync cursor not found")
		return
	}
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to fetch sync cursor")
		return
	}

	writeJSON(w, http.StatusOK, buildCursorResponse(rec, sub))
}

func (s *Service) handleAdvance(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	body, err := readLimitedBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}

	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idemKey != "" {
		scope := idempotencyScopeUpdate + ":" + id
		rec, found, lerr := s.idempotency.Lookup(p.TenantID, scope, idemKey, body)
		if lerr != nil {
			auth.WriteJSONError(w, http.StatusConflict, "IDEMPOTENCY_CONFLICT", lerr.Error())
			return
		}
		if found {
			writeRawJSON(w, rec.StatusCode, rec.ResponseBody)
			return
		}
	}

	var req advanceCursorRequest
	if err := json.Unmarshal(body, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON request body")
		return
	}
	if req.Version == nil || *req.Version < 1 {
		auth.WriteJSONError(w, http.StatusBadRequest, "VALIDATION_ERROR", "version is required for optimistic locking")
		return
	}
	if req.StorageBackend != nil {
		sb := strings.ToLower(strings.TrimSpace(*req.StorageBackend))
		if !isValidBackend(sb) {
			auth.WriteJSONError(w, http.StatusBadRequest, "VALIDATION_ERROR", "storage_backend must be opfs, indexeddb, or hybrid")
			return
		}
		req.StorageBackend = &sb
	}

	now := s.now()
	var rec SyncCursorRecord
	var sub *PushSubscriptionRecord

	err = s.db.Update(func(tx *bbolt.Tx) error {
		curBucket := tx.Bucket(bucketCursors)
		key := recordKey(p.TenantID, id)
		raw := curBucket.Get(key)
		if raw == nil {
			return errNotFound
		}
		if err := json.Unmarshal(raw, &rec); err != nil {
			return err
		}
		if rec.TenantID != p.TenantID {
			return errNotFound
		}
		if rec.DeletedAt != nil {
			return errDeleted
		}
		if rec.Version != *req.Version {
			return errVersionConflict
		}

		seq, serr := nextTenantSeq(tx, p.TenantID)
		if serr != nil {
			return serr
		}

		if req.OPFSCursor != nil {
			rec.OPFSCursor = *req.OPFSCursor
		}
		if req.IndexedDBCursor != nil {
			rec.IndexedDBCursor = *req.IndexedDBCursor
		}
		if req.StorageBackend != nil {
			rec.StorageBackend = *req.StorageBackend
		}
		rec.MonotonicSeq = seq
		rec.Version++
		rec.LastSyncedAt = now
		rec.UpdatedAt = now
		if rec.SyncStatus == "deleted" {
			return errDeleted
		}
		rec.SyncStatus = "active"
		rec.DegradedFallbackUsed = false
		rec.DegradedReason = ""

		if err := putJSON(curBucket, key, rec); err != nil {
			return err
		}
		sub = findActiveSubscription(tx, p.TenantID, rec.ID)
		return putEvent(tx, p, "cursor.advanced", rec.ID, rec.MonotonicSeq, rec.Version, now)
	})
	if errors.Is(err, errNotFound) || errors.Is(err, errDeleted) {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "sync cursor not found")
		return
	}
	if errors.Is(err, errVersionConflict) {
		auth.WriteJSONError(w, http.StatusConflict, "VERSION_CONFLICT", "optimistic lock version mismatch")
		return
	}
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to advance sync cursor")
		return
	}

	if req.NotifyPush && sub != nil {
		s.dispatchPushWithFallback(r.Context(), p.TenantID, &rec, sub, "cursor.advanced", now)
	}

	resp := buildCursorResponse(rec, sub)
	respBytes, err := json.Marshal(resp)
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "MARSHAL_ERROR", "failed to encode response")
		return
	}
	if idemKey != "" {
		scope := idempotencyScopeUpdate + ":" + id
		_ = s.idempotency.Save(p.TenantID, scope, idemKey, body, http.StatusOK, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusOK, respBytes)
}

func (s *Service) handleDelete(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	now := s.now()
	var rec SyncCursorRecord

	err := s.db.Update(func(tx *bbolt.Tx) error {
		curBucket := tx.Bucket(bucketCursors)
		key := recordKey(p.TenantID, id)
		raw := curBucket.Get(key)
		if raw == nil {
			return errNotFound
		}
		if err := json.Unmarshal(raw, &rec); err != nil {
			return err
		}
		if rec.TenantID != p.TenantID || rec.DeletedAt != nil {
			return errNotFound
		}

		seq, serr := nextTenantSeq(tx, p.TenantID)
		if serr != nil {
			return serr
		}

		rec.DeletedAt = &now
		rec.SyncStatus = "deleted"
		rec.MonotonicSeq = seq
		rec.Version++
		rec.UpdatedAt = now
		if err := putJSON(curBucket, key, rec); err != nil {
			return err
		}

		if sub := findActiveSubscription(tx, p.TenantID, rec.ID); sub != nil {
			sub.DeletedAt = &now
			sub.UpdatedAt = now
			if err := putJSON(tx.Bucket(bucketPushSubscriptions), recordKey(p.TenantID, sub.ID), sub); err != nil {
				return err
			}
		}

		return putEvent(tx, p, "cursor.deleted", rec.ID, rec.MonotonicSeq, rec.Version, now)
	})
	if errors.Is(err, errNotFound) {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "sync cursor not found")
		return
	}
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to delete sync cursor")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"feature_id":  FeatureID,
		"api_version": APIVersion,
		"id":          rec.ID,
		"deleted":     true,
		"deleted_at":  now,
		"version":     rec.Version,
	})
}

func (s *Service) dispatchPushWithFallback(ctx context.Context, tenantID string, rec *SyncCursorRecord, sub *PushSubscriptionRecord, eventAction string, now time.Time) {
	payload, _ := json.Marshal(map[string]any{
		"feature_id":    FeatureID,
		"event_type":    CloudEventType,
		"action":        eventAction,
		"cursor_id":     rec.ID,
		"device_id":     rec.DeviceID,
		"monotonic_seq": rec.MonotonicSeq,
		"version":       rec.Version,
		"sent_at":       now,
	})

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sub.EndpointURL, bytes.NewReader(payload))
	if err == nil {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("TTL", "60")
	}

	dispatched := false
	if err == nil {
		resp, derr := s.httpClient.Do(ctx, tenantID, req)
		if derr == nil && resp != nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				dispatched = true
			}
		}
	}

	sub.LastDispatchAt = &now
	sub.UpdatedAt = now
	rec.UpdatedAt = now

	if dispatched {
		sub.LastDispatchStatus = "sent"
		sub.DegradedFallbackUsed = false
		sub.DegradedReason = ""
		rec.SyncStatus = "active"
		rec.DegradedFallbackUsed = false
		rec.DegradedReason = ""
	} else {
		sub.LastDispatchStatus = "queued_offline"
		sub.DegradedFallbackUsed = true
		sub.DegradedReason = DegradedReasonProviderUnavailable
		rec.SyncStatus = "queued_offline"
		rec.DegradedFallbackUsed = true
		rec.DegradedReason = DegradedReasonProviderUnavailable
	}

	_ = s.db.Update(func(tx *bbolt.Tx) error {
		if err := putJSON(tx.Bucket(bucketCursors), recordKey(tenantID, rec.ID), rec); err != nil {
			return err
		}
		if err := putJSON(tx.Bucket(bucketPushSubscriptions), recordKey(tenantID, sub.ID), sub); err != nil {
			return err
		}
		if !dispatched {
			alert := QueuedPushAlert{
				ID:           makeResourceID("qpa", tenantID, rec.ID, now),
				TenantID:     tenantID,
				CursorID:     rec.ID,
				DeviceID:     rec.DeviceID,
				EndpointURL:  sub.EndpointURL,
				MonotonicSeq: rec.MonotonicSeq,
				EventType:    CloudEventType,
				Reason:       DegradedReasonProviderUnavailable,
				QueuedAt:     now,
			}
			return putJSON(tx.Bucket(bucketPushQueue), recordKey(tenantID, alert.ID), alert)
		}
		return nil
	})
}

func (s *Service) validatePushEndpoint(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return errors.New("invalid push endpoint URL")
	}
	if u.Scheme != "https" && !(s.allowLoopbackForTest && u.Scheme == "http") {
		return errors.New("push endpoint must use https")
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("push endpoint host is required")
	}
	lowerHost := strings.ToLower(host)
	if lowerHost == "localhost" {
		if s.allowLoopbackForTest {
			return nil
		}
		return errors.New("push endpoint loopback host is blocked")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() && s.allowLoopbackForTest {
			return nil
		}
		if isForbiddenIP(ip) {
			return errors.New("push endpoint resolves to a forbidden private or metadata address")
		}
	}
	return nil
}

func isForbiddenIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

func isValidBackend(b string) bool {
	return b == "opfs" || b == "indexeddb" || b == "hybrid"
}

func pushAAD(tenantID, cursorID, field string) []byte {
	return []byte(tenantID + "|" + cursorID + "|" + field)
}

func recordKey(tenantID, id string) []byte {
	return []byte(tenantID + "|" + id)
}

func makeResourceID(prefix, tenantID, seed string, now time.Time) string {
	digest := crypto.SHA256Hex([]byte(fmt.Sprintf("%s|%s|%s|%d", prefix, tenantID, seed, now.UnixNano())))
	return prefix + "_" + digest[:16]
}

func nextTenantSeq(tx *bbolt.Tx, tenantID string) (uint64, error) {
	b := tx.Bucket(bucketSeqCounters)
	key := []byte(tenantID)
	var seq uint64
	if raw := b.Get(key); len(raw) == 8 {
		seq = binary.BigEndian.Uint64(raw)
	}
	seq++
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, seq)
	if err := b.Put(key, buf); err != nil {
		return 0, err
	}
	return seq, nil
}

func findActiveSubscription(tx *bbolt.Tx, tenantID, cursorID string) *PushSubscriptionRecord {
	prefix := []byte(tenantID + "|")
	c := tx.Bucket(bucketPushSubscriptions).Cursor()
	for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
		var sub PushSubscriptionRecord
		if err := json.Unmarshal(v, &sub); err != nil {
			continue
		}
		if sub.TenantID == tenantID && sub.CursorID == cursorID && sub.DeletedAt == nil {
			subCopy := sub
			return &subCopy
		}
	}
	return nil
}

func putEvent(tx *bbolt.Tx, p auth.Principal, action, subjectID string, seq, version uint64, now time.Time) error {
	evt := CloudEvent{
		SpecVersion: "1.0",
		ID:          makeResourceID("evt", p.TenantID, subjectID+":"+action, now),
		Source:      CanonicalRoute,
		Type:        CloudEventType,
		Subject:     subjectID,
		Time:        now,
		TenantID:    p.TenantID,
		ActorID:     p.ActorID,
		Action:      action,
		Seq:         seq,
		Version:     version,
	}
	return putJSON(tx.Bucket(bucketEvents), recordKey(p.TenantID, evt.ID), evt)
}

func putJSON(b *bbolt.Bucket, key []byte, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return b.Put(key, raw)
}

func buildCursorResponse(rec SyncCursorRecord, sub *PushSubscriptionRecord) CursorResponse {
	resp := CursorResponse{
		FeatureID:            FeatureID,
		APIVersion:           APIVersion,
		EventType:            CloudEventType,
		Cursor:               rec,
		DegradedFallbackUsed: rec.DegradedFallbackUsed,
		DegradedReason:       rec.DegradedReason,
	}
	if sub != nil && sub.DeletedAt == nil {
		resp.PushSubscription = &PushSubscriptionView{
			ID:                   sub.ID,
			EndpointURL:          sub.EndpointURL,
			KeyVersion:           sub.KeyVersion,
			KeysEncrypted:        sub.P256DHCiphertext != "" && sub.AuthCiphertext != "",
			LastDispatchStatus:   sub.LastDispatchStatus,
			LastDispatchAt:       sub.LastDispatchAt,
			DegradedFallbackUsed: sub.DegradedFallbackUsed,
			DegradedReason:       sub.DegradedReason,
		}
	}
	return resp
}

func readLimitedBody(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, errors.New("request body is required")
	}
	defer r.Body.Close()
	limited := io.LimitReader(r.Body, maxBodyBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, errors.New("failed to read request body")
	}
	if len(data) > maxBodyBytes {
		return nil, errors.New("request body exceeds 1 MiB limit")
	}
	return data, nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	data, err := json.Marshal(payload)
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "MARSHAL_ERROR", "failed to encode response")
		return
	}
	writeRawJSON(w, status, data)
}

func writeRawJSON(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
