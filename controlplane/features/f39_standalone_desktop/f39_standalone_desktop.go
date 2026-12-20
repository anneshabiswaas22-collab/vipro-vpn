package f39_standalone_desktop

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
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
	FeatureCode                = "R28-F39"
	Tier                       = "Collab-Tier2"
	ServiceScope               = "collab.desktop.v1"
	CloudEventType             = "com.aether.r28.standalone_desktop_application.v1"
	CanonicalRoute             = "/api/v2/vipro_vpn/standalone-desktop-application"
	AliasRoute                 = "/api/v2/desktop/sync"
	ProviderCode               = "COL22"
	ErrCodeProviderUnavailable = "COL22_PROVIDER_UNAVAILABLE"

	BridgeWindowsWintunWFP  = "windows_wintun_wfp"
	BridgeMacOSNEPF         = "macos_ne_pf"
	BridgeLinuxNftablesEBPF = "linux_nftables_ebpf"

	maxRequestBodyBytes = 1 << 20
)

var (
	syncStateBucket = []byte("f39_desktop_sync_state")
	conflictsBucket = []byte("f39_desktop_conflicts")

	readRoles  = []string{"admin", "operator", "viewer", "reader"}
	writeRoles = []string{"admin", "operator"}
)

var (
	errNotFound        = errors.New("desktop sync state not found")
	errVersionConflict = errors.New("optimistic locking version conflict")
	errStateTombstoned = errors.New("desktop sync state is soft-deleted and cannot be resurrected")
	errInvalidUpdate   = errors.New("invalid desktop sync state update")
)

type Config struct {
	DB                   *bbolt.DB
	Guard                *auth.Guard
	KeychainKey          []byte
	UpdatePublicKey      ed25519.PublicKey
	Idempotency          *idempotency.Store
	Limiter              *ratelimit.Limiter
	HTTPClient           *resilienthttp.Client
	AllowLoopbackForTest bool
	Now                  func() time.Time
}

type Service struct {
	db                   *bbolt.DB
	guard                *auth.Guard
	keychainKey          []byte
	updatePubKey         ed25519.PublicKey
	idem                 *idempotency.Store
	limiter              *ratelimit.Limiter
	client               *resilienthttp.Client
	allowLoopbackForTest bool
	now                  func() time.Time
	seq                  atomic.Uint64
}

type UpdateManifest struct {
	Version    string    `json:"version"`
	Platform   string    `json:"platform"`
	SHA256Hex  string    `json:"sha256_hex"`
	Channel    string    `json:"channel"`
	ReleasedAt time.Time `json:"released_at"`
}

type DesktopSyncState struct {
	ID                   string     `json:"id"`
	TenantID             string     `json:"tenant_id"`
	DeviceID             string     `json:"device_id"`
	OSBridgeProfile      string     `json:"os_bridge_profile"`
	AirGappedLocalMode   bool       `json:"air_gapped_local_mode"`
	LastSeq              int64      `json:"last_seq"`
	PendingOps           int        `json:"pending_ops"`
	KeychainBlobEnc      string     `json:"keychain_blob_enc,omitempty"`
	KeychainKeyID        string     `json:"keychain_key_id,omitempty"`
	UpdateVersion        string     `json:"update_version,omitempty"`
	UpdateDigest         string     `json:"update_digest,omitempty"`
	UpdateSignature      string     `json:"update_signature,omitempty"`
	UpdateVerified       bool       `json:"update_verified"`
	UpdatePubKeyB64      string     `json:"update_pubkey_b64,omitempty"`
	ProbeURL             string     `json:"probe_url,omitempty"`
	DegradedFallbackUsed bool       `json:"degraded_fallback_used"`
	LastProbeCode        string     `json:"last_probe_code,omitempty"`
	LastProbeAt          *time.Time `json:"last_probe_at,omitempty"`
	Version              int        `json:"version"`
	CreatedBy            string     `json:"created_by"`
	UpdatedBy            string     `json:"updated_by"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
	DeletedAt            *time.Time `json:"deleted_at,omitempty"`
	DeletedBy            string     `json:"deleted_by,omitempty"`
}

type SyncConflict struct {
	ConflictID           string     `json:"conflict_id"`
	StateID              string     `json:"state_id"`
	TenantID             string     `json:"tenant_id"`
	EventType            string     `json:"event_type"`
	Action               string     `json:"action"`
	Reason               string     `json:"reason,omitempty"`
	PreviousSeq          int64      `json:"previous_seq"`
	NewSeq               int64      `json:"new_seq"`
	DegradedFallbackUsed bool       `json:"degraded_fallback_used"`
	ActorID              string     `json:"actor_id"`
	Version              int        `json:"version"`
	CreatedAt            time.Time  `json:"created_at"`
	DeletedAt            *time.Time `json:"deleted_at,omitempty"`
	DeletedBy            string     `json:"deleted_by,omitempty"`
}

type createRequest struct {
	ID                 string          `json:"id,omitempty"`
	DeviceID           string          `json:"device_id"`
	OSBridgeProfile    string          `json:"os_bridge_profile"`
	AirGappedLocalMode bool            `json:"air_gapped_local_mode"`
	LastSeq            int64           `json:"last_seq"`
	PendingOps         int             `json:"pending_ops"`
	KeychainSecret     string          `json:"keychain_secret,omitempty"`
	KeychainKeyID      string          `json:"keychain_key_id,omitempty"`
	ProbeURL           string          `json:"probe_url,omitempty"`
	UpdateManifest     *UpdateManifest `json:"update_manifest,omitempty"`
	UpdateSignature    string          `json:"update_signature,omitempty"`
}

type patchRequest struct {
	Version            *int    `json:"version"`
	OSBridgeProfile    *string `json:"os_bridge_profile,omitempty"`
	AirGappedLocalMode *bool   `json:"air_gapped_local_mode,omitempty"`
	LastSeq            *int64  `json:"last_seq,omitempty"`
	PendingOps         *int    `json:"pending_ops,omitempty"`
	KeychainSecret     *string `json:"keychain_secret,omitempty"`
	KeychainKeyID      *string `json:"keychain_key_id,omitempty"`
	ProbeURL           *string `json:"probe_url,omitempty"`
}

type verifyUpdateRequest struct {
	Manifest     UpdateManifest `json:"manifest"`
	Signature    string         `json:"signature"`
	PublicKeyB64 string         `json:"public_key_b64,omitempty"`
}

type verifyUpdateResponse struct {
	StateID  string           `json:"state_id"`
	Verified bool             `json:"verified"`
	State    DesktopSyncState `json:"state"`
}

type probeResponse struct {
	StateID              string           `json:"state_id"`
	TenantID             string           `json:"tenant_id"`
	AirGappedLocalMode   bool             `json:"air_gapped_local_mode"`
	DegradedFallbackUsed bool             `json:"degraded_fallback_used"`
	FallbackCode         string           `json:"fallback_code,omitempty"`
	ProbeStatus          int              `json:"probe_status,omitempty"`
	State                DesktopSyncState `json:"state"`
}

func NewService(cfg Config) (*Service, error) {
	if cfg.DB == nil {
		return nil, errors.New("bbolt db is required")
	}
	if cfg.Guard == nil {
		return nil, errors.New("auth guard is required")
	}
	if len(cfg.KeychainKey) != 32 {
		return nil, errors.New("keychain key must be exactly 32 bytes")
	}
	if len(cfg.UpdatePublicKey) != 0 && len(cfg.UpdatePublicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("update public key must be %d bytes", ed25519.PublicKeySize)
	}

	if err := cfg.DB.Update(func(tx *bbolt.Tx) error {
		if _, err := tx.CreateBucketIfNotExists(syncStateBucket); err != nil {
			return err
		}
		_, err := tx.CreateBucketIfNotExists(conflictsBucket)
		return err
	}); err != nil {
		return nil, fmt.Errorf("init f39 buckets: %w", err)
	}

	idem := cfg.Idempotency
	if idem == nil {
		var ierr error
		idem, ierr = idempotency.NewStore(cfg.DB)
		if ierr != nil {
			return nil, fmt.Errorf("f39: init idempotency: %w", ierr)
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

	keyCopy := make([]byte, len(cfg.KeychainKey))
	copy(keyCopy, cfg.KeychainKey)

	var pubCopy ed25519.PublicKey
	if len(cfg.UpdatePublicKey) == ed25519.PublicKeySize {
		pubCopy = make(ed25519.PublicKey, ed25519.PublicKeySize)
		copy(pubCopy, cfg.UpdatePublicKey)
	}

	return &Service{
		db:                   cfg.DB,
		guard:                cfg.Guard,
		keychainKey:          keyCopy,
		updatePubKey:         pubCopy,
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
		s.handleCreate(w, r, p)
	case len(parts) == 0 && r.Method == http.MethodGet:
		s.handleList(w, r, p)
	case len(parts) == 1 && r.Method == http.MethodGet:
		s.handleGet(w, r, p, parts[0])
	case len(parts) == 1 && r.Method == http.MethodPatch:
		s.handlePatch(w, r, p, parts[0])
	case len(parts) == 1 && r.Method == http.MethodDelete:
		s.handleDelete(w, r, p, parts[0])
	case len(parts) == 2 && parts[1] == "verify-update" && r.Method == http.MethodPost:
		s.handleVerifyUpdate(w, r, p, parts[0])
	case len(parts) == 2 && parts[1] == "probe" && r.Method == http.MethodPost:
		s.handleProbe(w, r, p, parts[0])
	case len(parts) == 2 && parts[1] == "conflicts" && r.Method == http.MethodGet:
		s.handleListConflicts(w, r, p, parts[0])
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
		rec, found, err := s.idem.Lookup(p.TenantID, "f39:create", idemKey, rawBody)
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

	var req createRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON request body")
		return
	}

	deviceID := strings.TrimSpace(req.DeviceID)
	if deviceID == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_DEVICE_ID", "device_id is required")
		return
	}
	if !isValidBridgeProfile(req.OSBridgeProfile) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BRIDGE_PROFILE", "os_bridge_profile must be windows_wintun_wfp, macos_ne_pf, or linux_nftables_ebpf")
		return
	}
	if req.LastSeq < 0 {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_SEQ", "last_seq must be non-negative")
		return
	}
	if req.PendingOps < 0 {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PENDING_OPS", "pending_ops must be non-negative")
		return
	}
	if strings.TrimSpace(req.ProbeURL) != "" {
		if err := s.validateProbeURL(req.ProbeURL); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	now := s.now().UTC()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("desk-%d-%d", now.UnixNano(), s.seq.Add(1))
	}

	var keychainEnc string
	keychainKeyID := strings.TrimSpace(req.KeychainKeyID)
	if req.KeychainSecret != "" {
		aad := []byte(p.TenantID + ":" + id)
		enc, err := crypto.EncryptAESGCM(s.keychainKey, []byte(req.KeychainSecret), aad)
		if err != nil {
			auth.WriteJSONError(w, http.StatusInternalServerError, "KEYCHAIN_ENCRYPT_FAILED", "failed to encrypt OS keychain blob")
			return
		}
		keychainEnc = enc
		if keychainKeyID == "" {
			keychainKeyID = "default-aes256gcm-v1"
		}
	}

	var updateVer, updateDigest, updateSig, updatePubB64 string
	updateVerified := false
	if req.UpdateManifest != nil {
		manifestBytes, err := canonicalManifestBytes(*req.UpdateManifest)
		if err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_MANIFEST", "failed to canonicalize update manifest")
			return
		}
		updateVer = req.UpdateManifest.Version
		updateDigest = crypto.SHA256Hex(manifestBytes)
		updateSig = strings.TrimSpace(req.UpdateSignature)
		if len(s.updatePubKey) == ed25519.PublicKeySize {
			updatePubB64 = base64.RawURLEncoding.EncodeToString(s.updatePubKey)
			updateVerified = crypto.VerifyEd25519(s.updatePubKey, manifestBytes, updateSig)
		}
		if !updateVerified {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_UPDATE_SIGNATURE", "Ed25519 update manifest signature verification failed")
			return
		}
	}

	state := DesktopSyncState{
		ID:                 id,
		TenantID:           p.TenantID,
		DeviceID:           deviceID,
		OSBridgeProfile:    req.OSBridgeProfile,
		AirGappedLocalMode: req.AirGappedLocalMode,
		LastSeq:            req.LastSeq,
		PendingOps:         req.PendingOps,
		KeychainBlobEnc:    keychainEnc,
		KeychainKeyID:      keychainKeyID,
		UpdateVersion:      updateVer,
		UpdateDigest:       updateDigest,
		UpdateSignature:    updateSig,
		UpdateVerified:     updateVerified,
		UpdatePubKeyB64:    updatePubB64,
		ProbeURL:           strings.TrimSpace(req.ProbeURL),
		Version:            1,
		CreatedBy:          p.ActorID,
		UpdatedBy:          p.ActorID,
		CreatedAt:          now,
		UpdatedAt:          now,
	}

	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(syncStateBucket)
		if raw := b.Get([]byte(id)); raw != nil {
			var existing DesktopSyncState
			if err := json.Unmarshal(raw, &existing); err == nil {
				if existing.DeletedAt != nil {
					return errStateTombstoned
				}
				return errors.New("desktop sync state id already exists")
			}
		}
		buf, err := json.Marshal(state)
		if err != nil {
			return err
		}
		if err := b.Put([]byte(id), buf); err != nil {
			return err
		}
		return s.appendConflictTx(tx, SyncConflict{
			ConflictID: fmt.Sprintf("evt-%d-%d", now.UnixNano(), s.seq.Add(1)),
			StateID:    state.ID,
			TenantID:   state.TenantID,
			EventType:  CloudEventType,
			Action:     "create",
			NewSeq:     state.LastSeq,
			ActorID:    p.ActorID,
			Version:    state.Version,
			CreatedAt:  now,
		})
	})
	if err != nil {
		if errors.Is(err, errStateTombstoned) {
			auth.WriteJSONError(w, http.StatusConflict, "STATE_TOMBSTONED", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusConflict, "STATE_EXISTS", err.Error())
		return
	}

	respBytes, _ := json.Marshal(state)
	if idemKey != "" {
		_ = s.idem.Save(p.TenantID, "f39:create", idemKey, rawBody, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) handleList(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	items := make([]DesktopSyncState, 0)
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(syncStateBucket)
		return b.ForEach(func(_, v []byte) error {
			var st DesktopSyncState
			if err := json.Unmarshal(v, &st); err != nil {
				return nil
			}
			if st.TenantID != p.TenantID || st.DeletedAt != nil {
				return nil
			}
			items = append(items, st)
			return nil
		})
	})
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "READ_FAILED", "failed to list desktop sync states")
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
	st, err := s.getTenantState(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "desktop sync state not found")
		return
	}
	writeJSON(w, http.StatusOK, st)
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
	if req.OSBridgeProfile != nil && !isValidBridgeProfile(*req.OSBridgeProfile) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BRIDGE_PROFILE", "os_bridge_profile must be windows_wintun_wfp, macos_ne_pf, or linux_nftables_ebpf")
		return
	}
	if req.LastSeq != nil && *req.LastSeq < 0 {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_SEQ", "last_seq must be non-negative")
		return
	}
	if req.PendingOps != nil && *req.PendingOps < 0 {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PENDING_OPS", "pending_ops must be non-negative")
		return
	}
	if req.ProbeURL != nil && strings.TrimSpace(*req.ProbeURL) != "" {
		if err := s.validateProbeURL(*req.ProbeURL); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	now := s.now().UTC()
	var updated DesktopSyncState
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(syncStateBucket)
		raw := b.Get([]byte(id))
		if raw == nil {
			return errNotFound
		}
		var existing DesktopSyncState
		if err := json.Unmarshal(raw, &existing); err != nil {
			return errNotFound
		}
		if existing.TenantID != p.TenantID || existing.DeletedAt != nil {
			return errNotFound
		}
		if existing.Version != *req.Version {
			return errVersionConflict
		}

		prevSeq := existing.LastSeq
		action := "update"
		reason := ""

		if req.OSBridgeProfile != nil {
			existing.OSBridgeProfile = *req.OSBridgeProfile
		}
		if req.AirGappedLocalMode != nil {
			existing.AirGappedLocalMode = *req.AirGappedLocalMode
		}
		if req.LastSeq != nil {
			if *req.LastSeq < existing.LastSeq {
				action = "seq_conflict"
				reason = "cursor regression detected during offline-first delta sync"
			}
			existing.LastSeq = *req.LastSeq
		}
		if req.PendingOps != nil {
			existing.PendingOps = *req.PendingOps
		}
		if req.KeychainSecret != nil {
			if *req.KeychainSecret == "" {
				existing.KeychainBlobEnc = ""
				existing.KeychainKeyID = ""
			} else {
				aad := []byte(p.TenantID + ":" + existing.ID)
				enc, err := crypto.EncryptAESGCM(s.keychainKey, []byte(*req.KeychainSecret), aad)
				if err != nil {
					return fmt.Errorf("%w: encrypt keychain: %v", errInvalidUpdate, err)
				}
				existing.KeychainBlobEnc = enc
				if req.KeychainKeyID != nil && strings.TrimSpace(*req.KeychainKeyID) != "" {
					existing.KeychainKeyID = strings.TrimSpace(*req.KeychainKeyID)
				} else if existing.KeychainKeyID == "" {
					existing.KeychainKeyID = "default-aes256gcm-v1"
				}
			}
		} else if req.KeychainKeyID != nil {
			existing.KeychainKeyID = strings.TrimSpace(*req.KeychainKeyID)
		}
		if req.ProbeURL != nil {
			existing.ProbeURL = strings.TrimSpace(*req.ProbeURL)
		}

		existing.Version++
		existing.UpdatedBy = p.ActorID
		existing.UpdatedAt = now

		buf, err := json.Marshal(existing)
		if err != nil {
			return err
		}
		if err := b.Put([]byte(id), buf); err != nil {
			return err
		}
		if err := s.appendConflictTx(tx, SyncConflict{
			ConflictID:  fmt.Sprintf("evt-%d-%d", now.UnixNano(), s.seq.Add(1)),
			StateID:     existing.ID,
			TenantID:    existing.TenantID,
			EventType:   CloudEventType,
			Action:      action,
			Reason:      reason,
			PreviousSeq: prevSeq,
			NewSeq:      existing.LastSeq,
			ActorID:     p.ActorID,
			Version:     existing.Version,
			CreatedAt:   now,
		}); err != nil {
			return err
		}
		updated = existing
		return nil
	})
	if err != nil {
		switch {
		case errors.Is(err, errNotFound):
			auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "desktop sync state not found")
		case errors.Is(err, errVersionConflict):
			auth.WriteJSONError(w, http.StatusConflict, "VERSION_CONFLICT", err.Error())
		case errors.Is(err, errInvalidUpdate):
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_UPDATE", err.Error())
		default:
			auth.WriteJSONError(w, http.StatusInternalServerError, "UPDATE_FAILED", "failed to update desktop sync state")
		}
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Service) handleDelete(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	now := s.now().UTC()
	var deletedVersion int
	err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(syncStateBucket)
		raw := b.Get([]byte(id))
		if raw == nil {
			return errNotFound
		}
		var existing DesktopSyncState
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

		// Cascade soft-delete to all conflict records belonging to this state.
		cb := tx.Bucket(conflictsBucket)
		var toUpdate []struct {
			key []byte
			rec SyncConflict
		}
		_ = cb.ForEach(func(k, v []byte) error {
			var rec SyncConflict
			if err := json.Unmarshal(v, &rec); err != nil {
				return nil
			}
			if rec.TenantID == p.TenantID && rec.StateID == id && rec.DeletedAt == nil {
				rec.DeletedAt = &now
				rec.DeletedBy = p.ActorID
				kc := make([]byte, len(k))
				copy(kc, k)
				toUpdate = append(toUpdate, struct {
					key []byte
					rec SyncConflict
				}{key: kc, rec: rec})
			}
			return nil
		})
		for _, item := range toUpdate {
			cbuf, err := json.Marshal(item.rec)
			if err != nil {
				return err
			}
			if err := cb.Put(item.key, cbuf); err != nil {
				return err
			}
		}

		return s.appendConflictTx(tx, SyncConflict{
			ConflictID: fmt.Sprintf("evt-%d-%d", now.UnixNano(), s.seq.Add(1)),
			StateID:    existing.ID,
			TenantID:   existing.TenantID,
			EventType:  CloudEventType,
			Action:     "delete",
			ActorID:    p.ActorID,
			Version:    existing.Version,
			CreatedAt:  now,
			DeletedAt:  &now,
			DeletedBy:  p.ActorID,
		})
	})
	if err != nil {
		if errors.Is(err, errNotFound) {
			auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "desktop sync state not found")
			return
		}
		auth.WriteJSONError(w, http.StatusInternalServerError, "DELETE_FAILED", "failed to soft-delete desktop sync state")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":         id,
		"deleted":    true,
		"deleted_at": now,
		"version":    deletedVersion,
	})
}

func (s *Service) handleVerifyUpdate(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	if _, err := s.getTenantState(p.TenantID, id); err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "desktop sync state not found")
		return
	}
	rawBody, err := readBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	var req verifyUpdateRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON request body")
		return
	}
	if strings.TrimSpace(req.Manifest.Version) == "" || strings.TrimSpace(req.Manifest.SHA256Hex) == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_MANIFEST", "manifest version and sha256_hex are required")
		return
	}

	pub := s.updatePubKey
	if strings.TrimSpace(req.PublicKeyB64) != "" {
		rawPub, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(req.PublicKeyB64))
		if err != nil || len(rawPub) != ed25519.PublicKeySize {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PUBLIC_KEY", "public_key_b64 must be a valid base64url Ed25519 public key")
			return
		}
		pub = ed25519.PublicKey(rawPub)
	}
	if len(pub) != ed25519.PublicKeySize {
		auth.WriteJSONError(w, http.StatusBadRequest, "MISSING_PUBLIC_KEY", "no Ed25519 public key configured for manifest verification")
		return
	}

	manifestBytes, err := canonicalManifestBytes(req.Manifest)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_MANIFEST", "failed to canonicalize update manifest")
		return
	}
	verified := crypto.VerifyEd25519(pub, manifestBytes, strings.TrimSpace(req.Signature))
	if !verified {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_UPDATE_SIGNATURE", "Ed25519 update manifest signature verification failed")
		return
	}

	now := s.now().UTC()
	var updated DesktopSyncState
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(syncStateBucket)
		raw := b.Get([]byte(id))
		if raw == nil {
			return errNotFound
		}
		var existing DesktopSyncState
		if err := json.Unmarshal(raw, &existing); err != nil {
			return errNotFound
		}
		if existing.TenantID != p.TenantID || existing.DeletedAt != nil {
			return errNotFound
		}

		existing.UpdateVersion = req.Manifest.Version
		existing.UpdateDigest = crypto.SHA256Hex(manifestBytes)
		existing.UpdateSignature = strings.TrimSpace(req.Signature)
		existing.UpdateVerified = true
		existing.UpdatePubKeyB64 = base64.RawURLEncoding.EncodeToString(pub)
		existing.UpdatedAt = now
		existing.UpdatedBy = p.ActorID
		existing.Version++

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
		auth.WriteJSONError(w, http.StatusInternalServerError, "UPDATE_FAILED", "failed to persist verified update manifest")
		return
	}

	writeJSON(w, http.StatusOK, verifyUpdateResponse{
		StateID:  updated.ID,
		Verified: true,
		State:    updated,
	})
}

func (s *Service) handleProbe(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	st, err := s.getTenantState(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "desktop sync state not found")
		return
	}

	probeStatus := 0
	degraded := false
	fallbackCode := ""

	if st.AirGappedLocalMode {
		degraded = true
		fallbackCode = ErrCodeProviderUnavailable
	} else {
		if strings.TrimSpace(st.ProbeURL) == "" {
			auth.WriteJSONError(w, http.StatusBadRequest, "MISSING_PROBE_URL", "probe_url is not configured for this desktop sync state")
			return
		}
		if err := s.validateProbeURL(st.ProbeURL); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
		probeReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, st.ProbeURL, nil)
		if err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
		probeReq.Header.Set("User-Agent", "vipro-vpn-f39-desktop-probe/1.0")

		resp, doErr := s.client.Do(r.Context(), p.TenantID, probeReq)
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
	}

	now := s.now().UTC()
	var updated DesktopSyncState
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(syncStateBucket)
		raw := b.Get([]byte(id))
		if raw == nil {
			return errNotFound
		}
		var existing DesktopSyncState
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
		if err := s.appendConflictTx(tx, SyncConflict{
			ConflictID:           fmt.Sprintf("evt-%d-%d", now.UnixNano(), s.seq.Add(1)),
			StateID:              existing.ID,
			TenantID:             existing.TenantID,
			EventType:            CloudEventType,
			Action:               action,
			DegradedFallbackUsed: degraded,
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
		StateID:              updated.ID,
		TenantID:             updated.TenantID,
		AirGappedLocalMode:   updated.AirGappedLocalMode,
		DegradedFallbackUsed: degraded,
		FallbackCode:         fallbackCode,
		ProbeStatus:          probeStatus,
		State:                updated,
	})
}

func (s *Service) handleListConflicts(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	if _, err := s.getTenantState(p.TenantID, id); err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "desktop sync state not found")
		return
	}
	items := make([]SyncConflict, 0)
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(conflictsBucket)
		return b.ForEach(func(_, v []byte) error {
			var rec SyncConflict
			if err := json.Unmarshal(v, &rec); err != nil {
				return nil
			}
			if rec.TenantID != p.TenantID || rec.StateID != id || rec.DeletedAt != nil {
				return nil
			}
			items = append(items, rec)
			return nil
		})
	})
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "READ_FAILED", "failed to list desktop conflicts")
		return
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].ConflictID < items[j].ConflictID
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items,
		"count": len(items),
	})
}

func (s *Service) DecryptKeychainBlob(tenantID, stateID, encoded string) ([]byte, error) {
	aad := []byte(tenantID + ":" + stateID)
	return crypto.DecryptAESGCM(s.keychainKey, encoded, aad)
}

func (s *Service) VerifyUpdateManifest(pub ed25519.PublicKey, manifest UpdateManifest, sigB64 string) bool {
	payload, err := canonicalManifestBytes(manifest)
	if err != nil {
		return false
	}
	return crypto.VerifyEd25519(pub, payload, sigB64)
}

func canonicalManifestBytes(m UpdateManifest) ([]byte, error) {
	clean := UpdateManifest{
		Version:    strings.TrimSpace(m.Version),
		Platform:   strings.TrimSpace(m.Platform),
		SHA256Hex:  strings.TrimSpace(m.SHA256Hex),
		Channel:    strings.TrimSpace(m.Channel),
		ReleasedAt: m.ReleasedAt.UTC(),
	}
	return json.Marshal(clean)
}

func (s *Service) getTenantState(tenantID, id string) (DesktopSyncState, error) {
	var st DesktopSyncState
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(syncStateBucket)
		raw := b.Get([]byte(id))
		if raw == nil {
			return errNotFound
		}
		if err := json.Unmarshal(raw, &st); err != nil {
			return errNotFound
		}
		if st.TenantID != tenantID || st.DeletedAt != nil {
			return errNotFound
		}
		return nil
	})
	return st, err
}

func (s *Service) appendConflictTx(tx *bbolt.Tx, rec SyncConflict) error {
	buf, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return tx.Bucket(conflictsBucket).Put([]byte(rec.ConflictID), buf)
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

func isValidBridgeProfile(profile string) bool {
	switch profile {
	case BridgeWindowsWintunWFP, BridgeMacOSNEPF, BridgeLinuxNftablesEBPF:
		return true
	default:
		return false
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
