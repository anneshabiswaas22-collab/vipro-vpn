package f32_plugin_runtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/resilienthttp"
	bolt "go.etcd.io/bbolt"
)

const (
	CanonicalRoute = "/api/v2/vipro_vpn/sandboxed-plugin-marketplace-hook-runtime"
	AliasRoute     = "/api/v2/plugins/runtime"
	CloudEventType = "com.aether.r28.sandboxed_plugin_marketplace_hook_runtime.v1"
	ProviderCode   = "CORE32"

	bucketExtensions = "f32_installed_extensions"
	idemScope        = "f32_plugin_runtime"
)

var allowedCapabilities = map[string]bool{
	"hook:pre_connect":  true,
	"hook:post_connect": true,
	"hook:dns_filter":   true,
	"hook:telemetry":    true,
	"kv:tenant_read":    true,
}

type InstalledExtension struct {
	ID                   string   `json:"id"`
	TenantID             string   `json:"tenant_id"`
	ActorID              string   `json:"actor_id"`
	IdempotencyKey       string   `json:"idempotency_key"`
	PluginSlug           string   `json:"plugin_slug"`
	PluginVersion        string   `json:"plugin_version"`
	Capabilities         []string `json:"capabilities"`
	CPUQuotaMS           int      `json:"cpu_quota_ms"`
	RAMQuotaMB           int      `json:"ram_quota_mb"`
	LifecycleStatus      string   `json:"lifecycle_status"`
	Ed25519SigB64        string   `json:"ed25519_sig_b64"`
	SignatureVerified    bool     `json:"signature_verified"`
	DegradedFallbackUsed bool     `json:"degraded_fallback_used"`
	ProviderStatus       string   `json:"provider_status"`
	CloudEventType       string   `json:"cloud_event_type"`
	Version              int64    `json:"version"`
	AuditChecksum        string   `json:"audit_checksum"`
	CreatedAt            string   `json:"created_at"`
	UpdatedAt            string   `json:"updated_at"`
	DeletedAt            string   `json:"deleted_at,omitempty"`
}

type createRequest struct {
	PluginSlug    string   `json:"plugin_slug"`
	PluginVersion string   `json:"plugin_version"`
	Capabilities  []string `json:"capabilities"`
	CPUQuotaMS    int      `json:"cpu_quota_ms"`
	RAMQuotaMB    int      `json:"ram_quota_mb"`
}

type updateRequest struct {
	ID              string `json:"id"`
	Version         int64  `json:"version"`
	LifecycleStatus string `json:"lifecycle_status"`
}

type Config struct {
	DB              *bolt.DB
	Guard           *auth.Guard
	RegistryURL     string
	AllowLoopback   bool
	RateLimitPerSec float64
	RateLimitBurst  int
}

type Service struct {
	db          *bolt.DB
	guard       *auth.Guard
	idem        *idempotency.Store
	limiter     *ratelimit.Limiter
	httpClient  *resilienthttp.Client
	registryURL string
	pubKey      ed25519.PublicKey
	privKey     ed25519.PrivateKey
}

func NewService(cfg Config) (*Service, error) {
	if cfg.DB == nil || cfg.Guard == nil {
		return nil, errors.New("f32: db and auth guard are required")
	}
	pub, priv, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		return nil, fmt.Errorf("f32: generate ed25519: %w", err)
	}
	idem, err := idempotency.NewStore(cfg.DB)
	if err != nil {
		return nil, fmt.Errorf("f32: init idempotency: %w", err)
	}
	err = cfg.DB.Update(func(tx *bolt.Tx) error {
		_, berr := tx.CreateBucketIfNotExists([]byte(bucketExtensions))
		return berr
	})
	if err != nil {
		return nil, fmt.Errorf("f32: init bucket: %w", err)
	}
	rate := cfg.RateLimitPerSec
	if rate <= 0 {
		rate = 25
	}
	burst := cfg.RateLimitBurst
	if burst <= 0 {
		burst = 50
	}
	client := resilienthttp.NewClient(resilienthttp.Config{
		ProviderCode:         ProviderCode,
		ConnectTimeout:       1500 * time.Millisecond,
		RequestTimeout:       5 * time.Second,
		MaxRetries:           3,
		FailureLimit:         5,
		Window:               30 * time.Second,
		BaseBackoff:          40 * time.Millisecond,
		AllowLoopbackForTest: cfg.AllowLoopback,
	})
	return &Service{
		db:          cfg.DB,
		guard:       cfg.Guard,
		idem:        idem,
		limiter:     ratelimit.NewLimiter(rate, burst),
		httpClient:  client,
		registryURL: strings.TrimSpace(cfg.RegistryURL),
		pubKey:      pub,
		privKey:     priv,
	}, nil
}

func (s *Service) RegisterRoutes(mux *http.ServeMux) {
	handler := s.guard.Middleware([]string{"admin", "operator"}, http.HandlerFunc(s.handle))
	mux.Handle(CanonicalRoute, handler)
	mux.Handle(AliasRoute, handler)
}

func (s *Service) handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}
	allowed, retryAfter := s.limiter.Allow(p.TenantID)
	if !allowed {
		secs := int(retryAfter.Seconds())
		if secs < 1 {
			secs = 1
		}
		w.Header().Set("Retry-After", fmt.Sprintf("%d", secs))
		auth.WriteJSONError(w, http.StatusTooManyRequests, "RATE_LIMITED", "tenant rate limit exceeded")
		return
	}

	switch r.Method {
	case http.MethodPost:
		s.handleCreate(w, r, p)
	case http.MethodGet:
		s.handleGet(w, r, p)
	case http.MethodPatch:
		s.handlePatch(w, r, p)
	case http.MethodDelete:
		s.handleDelete(w, r, p)
	default:
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
	}
}

func (s *Service) handleCreate(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", "failed to read body")
		return
	}
	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idemKey == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "MISSING_IDEMPOTENCY_KEY", "Idempotency-Key header is required")
		return
	}
	if rec, found, err := s.idem.Lookup(p.TenantID, idemScope, idemKey, bodyBytes); err != nil {
		auth.WriteJSONError(w, http.StatusConflict, "IDEMPOTENCY_CONFLICT", "idempotency key reused with different payload")
		return
	} else if found {
		w.Header().Set("X-Idempotent-Replay", "true")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(rec.StatusCode)
		_, _ = w.Write(rec.ResponseBody)
		return
	}

	var req createRequest
	if err := json.Unmarshal(bodyBytes, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	req.PluginSlug = strings.TrimSpace(req.PluginSlug)
	req.PluginVersion = strings.TrimSpace(req.PluginVersion)
	if req.PluginSlug == "" || req.PluginVersion == "" || len(req.Capabilities) == 0 {
		auth.WriteJSONError(w, http.StatusBadRequest, "MISSING_FIELDS", "plugin_slug, plugin_version, and capabilities are required")
		return
	}
	for _, capName := range req.Capabilities {
		if !allowedCapabilities[capName] {
			auth.WriteJSONError(w, http.StatusBadRequest, "FORBIDDEN_CAPABILITY", "requested capability is outside sandbox allowlist: "+capName)
			return
		}
	}
	if req.CPUQuotaMS <= 0 {
		req.CPUQuotaMS = 15
	}
	if req.CPUQuotaMS > 20 {
		auth.WriteJSONError(w, http.StatusBadRequest, "QUOTA_EXCEEDED", "cpu_quota_ms must not exceed 20ms SLA ceiling")
		return
	}
	if req.RAMQuotaMB <= 0 {
		req.RAMQuotaMB = 64
	}
	if req.RAMQuotaMB > 256 {
		auth.WriteJSONError(w, http.StatusBadRequest, "QUOTA_EXCEEDED", "ram_quota_mb must not exceed 256MB sandbox cap")
		return
	}

	degraded, providerStatus := s.probeRegistry(r.Context(), p.TenantID, req.PluginSlug, req.PluginVersion)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	id := "ext-" + crypto.SHA256Hex([]byte(p.TenantID + "|" + idemKey + "|" + req.PluginSlug))[:16]
	manifest := fmt.Sprintf("%s|%s|%s|%s|%d|%d", id, p.TenantID, req.PluginSlug, req.PluginVersion, req.CPUQuotaMS, req.RAMQuotaMB)
	sig := crypto.SignEd25519(s.privKey, []byte(manifest))
	verified := crypto.VerifyEd25519(s.pubKey, []byte(manifest), sig)

	ext := InstalledExtension{
		ID:                   id,
		TenantID:             p.TenantID,
		ActorID:              p.ActorID,
		IdempotencyKey:       idemKey,
		PluginSlug:           req.PluginSlug,
		PluginVersion:        req.PluginVersion,
		Capabilities:         req.Capabilities,
		CPUQuotaMS:           req.CPUQuotaMS,
		RAMQuotaMB:           req.RAMQuotaMB,
		LifecycleStatus:      "installed",
		Ed25519SigB64:        sig,
		SignatureVerified:    verified,
		DegradedFallbackUsed: degraded,
		ProviderStatus:       providerStatus,
		CloudEventType:       CloudEventType,
		Version:              1,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	ext.AuditChecksum = computeExtChecksum(ext)

	err = s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketExtensions))
		key := extKey(p.TenantID, ext.ID)
		if existingRaw := b.Get(key); existingRaw != nil {
			var existing InstalledExtension
			if uerr := json.Unmarshal(existingRaw, &existing); uerr == nil && existing.DeletedAt != "" {
				return errors.New("soft-deleted extension cannot be resurrected")
			}
		}
		raw, merr := json.Marshal(ext)
		if merr != nil {
			return merr
		}
		return b.Put(key, raw)
	})
	if err != nil {
		if strings.Contains(err.Error(), "resurrected") {
			auth.WriteJSONError(w, http.StatusConflict, "DELETED_CONFLICT", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to persist extension")
		return
	}

	respBytes, _ := json.Marshal(ext)
	_ = s.idem.Save(p.TenantID, idemScope, idemKey, bodyBytes, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(respBytes)
}

func (s *Service) handleGet(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id != "" {
		var ext InstalledExtension
		found := false
		_ = s.db.View(func(tx *bolt.Tx) error {
			raw := tx.Bucket([]byte(bucketExtensions)).Get(extKey(p.TenantID, id))
			if raw != nil {
				if err := json.Unmarshal(raw, &ext); err == nil && ext.DeletedAt == "" {
					found = true
				}
			}
			return nil
		})
		if !found {
			auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "extension not found")
			return
		}
		writeJSON(w, http.StatusOK, ext)
		return
	}

	items := make([]InstalledExtension, 0)
	prefix := []byte(p.TenantID + "|")
	_ = s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket([]byte(bucketExtensions)).Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var ext InstalledExtension
			if err := json.Unmarshal(v, &ext); err == nil && ext.DeletedAt == "" {
				items = append(items, ext)
			}
		}
		return nil
	})
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "count": len(items)})
}

func (s *Service) handlePatch(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	var req updateRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	if strings.TrimSpace(req.ID) == "" || req.Version <= 0 {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "id and positive version are required")
		return
	}
	req.LifecycleStatus = strings.ToLower(strings.TrimSpace(req.LifecycleStatus))
	if req.LifecycleStatus != "enabled" && req.LifecycleStatus != "quarantined" && req.LifecycleStatus != "revoked" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_STATUS", "lifecycle_status must be enabled, quarantined, or revoked")
		return
	}

	var updated InstalledExtension
	var statusErr int
	var errCode, errMsg string
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketExtensions))
		key := extKey(p.TenantID, req.ID)
		raw := b.Get(key)
		if raw == nil {
			statusErr, errCode, errMsg = http.StatusNotFound, "NOT_FOUND", "extension not found"
			return errors.New(errMsg)
		}
		var ext InstalledExtension
		if err := json.Unmarshal(raw, &ext); err != nil {
			return err
		}
		if ext.DeletedAt != "" {
			statusErr, errCode, errMsg = http.StatusConflict, "DELETED_CONFLICT", "cannot update soft-deleted extension"
			return errors.New(errMsg)
		}
		if ext.Version != req.Version {
			statusErr, errCode, errMsg = http.StatusConflict, "VERSION_CONFLICT", "optimistic lock version mismatch"
			return errors.New(errMsg)
		}
		ext.LifecycleStatus = req.LifecycleStatus
		ext.Version++
		ext.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
		ext.AuditChecksum = computeExtChecksum(ext)
		newRaw, merr := json.Marshal(ext)
		if merr != nil {
			return merr
		}
		if perr := b.Put(key, newRaw); perr != nil {
			return perr
		}
		updated = ext
		return nil
	})
	if err != nil {
		if statusErr == 0 {
			statusErr, errCode, errMsg = http.StatusInternalServerError, "STORAGE_ERROR", err.Error()
		}
		auth.WriteJSONError(w, statusErr, errCode, errMsg)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Service) handleDelete(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "MISSING_ID", "id query parameter is required")
		return
	}
	var statusErr int
	var errCode, errMsg string
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketExtensions))
		key := extKey(p.TenantID, id)
		raw := b.Get(key)
		if raw == nil {
			statusErr, errCode, errMsg = http.StatusNotFound, "NOT_FOUND", "extension not found"
			return errors.New(errMsg)
		}
		var ext InstalledExtension
		if err := json.Unmarshal(raw, &ext); err != nil {
			return err
		}
		if ext.DeletedAt != "" {
			statusErr, errCode, errMsg = http.StatusNotFound, "NOT_FOUND", "extension already deleted"
			return errors.New(errMsg)
		}
		now := time.Now().UTC().Format(time.RFC3339Nano)
		ext.DeletedAt = now
		ext.LifecycleStatus = "revoked"
		ext.Version++
		ext.UpdatedAt = now
		ext.AuditChecksum = computeExtChecksum(ext)
		newRaw, merr := json.Marshal(ext)
		if merr != nil {
			return merr
		}
		return b.Put(key, newRaw)
	})
	if err != nil {
		if statusErr == 0 {
			statusErr, errCode, errMsg = http.StatusInternalServerError, "STORAGE_ERROR", err.Error()
		}
		auth.WriteJSONError(w, statusErr, errCode, errMsg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})
}

func (s *Service) probeRegistry(ctx context.Context, tenantID, slug, ver string) (bool, string) {
	if s.registryURL == "" {
		return true, "CORE32_PROVIDER_UNAVAILABLE"
	}
	payload, _ := json.Marshal(map[string]string{
		"tenant_id": tenantID, "plugin_slug": slug, "plugin_version": ver, "event_type": CloudEventType,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.registryURL, bytes.NewReader(payload))
	if err != nil {
		return true, "CORE32_PROVIDER_UNAVAILABLE"
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.httpClient.Do(ctx, tenantID, req)
	if err != nil {
		return true, "CORE32_PROVIDER_UNAVAILABLE"
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return true, "CORE32_PROVIDER_UNAVAILABLE"
	}
	return false, "CORE32_VERIFIED"
}

func extKey(tenantID, id string) []byte { return []byte(tenantID + "|" + id) }

func computeExtChecksum(e InstalledExtension) string {
	raw := fmt.Sprintf("%s|%s|%s|%s|%s|%d|%s", e.ID, e.TenantID, e.PluginSlug, e.PluginVersion, e.LifecycleStatus, e.Version, e.DeletedAt)
	return crypto.SHA256Hex([]byte(raw))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
