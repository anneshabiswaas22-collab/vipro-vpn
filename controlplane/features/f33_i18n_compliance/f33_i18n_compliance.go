package f33_i18n_compliance

import (
	"bytes"
	"compress/gzip"
	"context"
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
	CanonicalRoute = "/api/v2/vipro_vpn/full-i18n-rtl-regional-compliance-pack"
	AliasRoute     = "/api/v2/ux/i18n"
	CloudEventType = "com.aether.r28.full_i18n_rtl_regional_compliance_pack.v1"
	ProviderCode   = "CORE33"

	bucketBundles    = "f33_i18n_bundles"
	idemScope        = "f33_i18n_compliance"
	maxGzipSizeBytes = 15 * 1024
)

var rtlPrefixes = map[string]bool{"ar": true, "he": true, "fa": true, "ur": true}
var validCompliance = map[string]bool{"GDPR": true, "DPDP": true, "CCPA": true, "LGPD": true, "GLOBAL": true}

type I18nBundle struct {
	ID                   string            `json:"id"`
	TenantID             string            `json:"tenant_id"`
	ActorID              string            `json:"actor_id"`
	IdempotencyKey       string            `json:"idempotency_key"`
	Locale               string            `json:"locale"`
	TextDirection        string            `json:"text_direction"`
	CompliancePack       string            `json:"compliance_pack"`
	GzipSizeBytes        int               `json:"gzip_size_bytes"`
	Messages             map[string]string `json:"messages"`
	HMACSigHex           string            `json:"hmac_sig_hex"`
	DegradedFallbackUsed bool              `json:"degraded_fallback_used"`
	ProviderStatus       string            `json:"provider_status"`
	CloudEventType       string            `json:"cloud_event_type"`
	Version              int64             `json:"version"`
	AuditChecksum        string            `json:"audit_checksum"`
	CreatedAt            string            `json:"created_at"`
	UpdatedAt            string            `json:"updated_at"`
	DeletedAt            string            `json:"deleted_at,omitempty"`
}

type createRequest struct {
	Locale         string            `json:"locale"`
	CompliancePack string            `json:"compliance_pack"`
	Messages       map[string]string `json:"messages"`
}

type updateRequest struct {
	ID             string            `json:"id"`
	Version        int64             `json:"version"`
	CompliancePack string            `json:"compliance_pack,omitempty"`
	Messages       map[string]string `json:"messages,omitempty"`
}

type Config struct {
	DB              *bolt.DB
	Guard           *auth.Guard
	SigningKey      []byte
	CDNEndpoint     string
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
	cdnEndpoint string
	signingKey  []byte
}

func NewService(cfg Config) (*Service, error) {
	if cfg.DB == nil || cfg.Guard == nil {
		return nil, errors.New("f33: db and auth guard are required")
	}
	if len(cfg.SigningKey) < 32 {
		return nil, errors.New("f33: signing key must be at least 32 bytes")
	}
	idem, err := idempotency.NewStore(cfg.DB)
	if err != nil {
		return nil, fmt.Errorf("f33: init idempotency: %w", err)
	}
	err = cfg.DB.Update(func(tx *bolt.Tx) error {
		_, berr := tx.CreateBucketIfNotExists([]byte(bucketBundles))
		return berr
	})
	if err != nil {
		return nil, fmt.Errorf("f33: init bucket: %w", err)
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
		cdnEndpoint: strings.TrimSpace(cfg.CDNEndpoint),
		signingKey:  cfg.SigningKey,
	}, nil
}

func (s *Service) RegisterRoutes(mux *http.ServeMux) {
	handler := s.guard.Middleware([]string{"admin", "operator", "translator"}, http.HandlerFunc(s.handle))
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
	req.Locale = strings.TrimSpace(req.Locale)
	req.CompliancePack = strings.ToUpper(strings.TrimSpace(req.CompliancePack))
	if req.Locale == "" || !validCompliance[req.CompliancePack] || len(req.Messages) == 0 {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "locale, valid compliance_pack (GDPR/DPDP/CCPA/LGPD/GLOBAL), and non-empty messages are required")
		return
	}
	gzSize, err := measureGzipSize(req.Messages)
	if err != nil || gzSize > maxGzipSizeBytes {
		auth.WriteJSONError(w, http.StatusBadRequest, "BUNDLE_TOO_LARGE", "gzipped locale bundle exceeds 15KB SLA limit")
		return
	}

	dir := detectDirection(req.Locale)
	degraded, providerStatus := s.publishToCDN(r.Context(), p.TenantID, req.Locale, req.CompliancePack)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	id := "i18n-" + crypto.SHA256Hex([]byte(p.TenantID + "|" + idemKey + "|" + req.Locale))[:16]

	bundle := I18nBundle{
		ID:                   id,
		TenantID:             p.TenantID,
		ActorID:              p.ActorID,
		IdempotencyKey:       idemKey,
		Locale:               req.Locale,
		TextDirection:        dir,
		CompliancePack:       req.CompliancePack,
		GzipSizeBytes:        gzSize,
		Messages:             req.Messages,
		DegradedFallbackUsed: degraded,
		ProviderStatus:       providerStatus,
		CloudEventType:       CloudEventType,
		Version:              1,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	bundle.AuditChecksum = computeBundleChecksum(bundle)
	sig, serr := crypto.SignHMACSHA256(s.signingKey, []byte(bundle.AuditChecksum))
	if serr != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "SIGNING_ERROR", "failed to sign bundle")
		return
	}
	bundle.HMACSigHex = sig

	err = s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketBundles))
		key := bundleKey(p.TenantID, bundle.ID)
		if existingRaw := b.Get(key); existingRaw != nil {
			var existing I18nBundle
			if uerr := json.Unmarshal(existingRaw, &existing); uerr == nil && existing.DeletedAt != "" {
				return errors.New("soft-deleted bundle cannot be resurrected")
			}
		}
		raw, merr := json.Marshal(bundle)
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
		auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to persist bundle")
		return
	}

	respBytes, _ := json.Marshal(bundle)
	_ = s.idem.Save(p.TenantID, idemScope, idemKey, bodyBytes, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(respBytes)
}

func (s *Service) handleGet(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id != "" {
		var b I18nBundle
		found := false
		_ = s.db.View(func(tx *bolt.Tx) error {
			raw := tx.Bucket([]byte(bucketBundles)).Get(bundleKey(p.TenantID, id))
			if raw != nil {
				if err := json.Unmarshal(raw, &b); err == nil && b.DeletedAt == "" {
					found = true
				}
			}
			return nil
		})
		if !found {
			auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "bundle not found")
			return
		}
		writeJSON(w, http.StatusOK, b)
		return
	}

	items := make([]I18nBundle, 0)
	prefix := []byte(p.TenantID + "|")
	_ = s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket([]byte(bucketBundles)).Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var b I18nBundle
			if err := json.Unmarshal(v, &b); err == nil && b.DeletedAt == "" {
				items = append(items, b)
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

	var updated I18nBundle
	var statusErr int
	var errCode, errMsg string
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketBundles))
		key := bundleKey(p.TenantID, req.ID)
		raw := b.Get(key)
		if raw == nil {
			statusErr, errCode, errMsg = http.StatusNotFound, "NOT_FOUND", "bundle not found"
			return errors.New(errMsg)
		}
		var rec I18nBundle
		if err := json.Unmarshal(raw, &rec); err != nil {
			return err
		}
		if rec.DeletedAt != "" {
			statusErr, errCode, errMsg = http.StatusConflict, "DELETED_CONFLICT", "cannot update soft-deleted bundle"
			return errors.New(errMsg)
		}
		if rec.Version != req.Version {
			statusErr, errCode, errMsg = http.StatusConflict, "VERSION_CONFLICT", "optimistic lock version mismatch"
			return errors.New(errMsg)
		}
		if cp := strings.ToUpper(strings.TrimSpace(req.CompliancePack)); cp != "" {
			if !validCompliance[cp] {
				statusErr, errCode, errMsg = http.StatusBadRequest, "INVALID_COMPLIANCE", "invalid compliance_pack"
				return errors.New(errMsg)
			}
			rec.CompliancePack = cp
		}
		if req.Messages != nil {
			gzSize, gerr := measureGzipSize(req.Messages)
			if gerr != nil || gzSize > maxGzipSizeBytes {
				statusErr, errCode, errMsg = http.StatusBadRequest, "BUNDLE_TOO_LARGE", "gzipped bundle exceeds 15KB"
				return errors.New(errMsg)
			}
			rec.Messages = req.Messages
			rec.GzipSizeBytes = gzSize
		}
		rec.Version++
		rec.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
		rec.AuditChecksum = computeBundleChecksum(rec)
		sig, serr := crypto.SignHMACSHA256(s.signingKey, []byte(rec.AuditChecksum))
		if serr != nil {
			return serr
		}
		rec.HMACSigHex = sig
		newRaw, merr := json.Marshal(rec)
		if merr != nil {
			return merr
		}
		if perr := b.Put(key, newRaw); perr != nil {
			return perr
		}
		updated = rec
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
		b := tx.Bucket([]byte(bucketBundles))
		key := bundleKey(p.TenantID, id)
		raw := b.Get(key)
		if raw == nil {
			statusErr, errCode, errMsg = http.StatusNotFound, "NOT_FOUND", "bundle not found"
			return errors.New(errMsg)
		}
		var rec I18nBundle
		if err := json.Unmarshal(raw, &rec); err != nil {
			return err
		}
		if rec.DeletedAt != "" {
			statusErr, errCode, errMsg = http.StatusNotFound, "NOT_FOUND", "bundle already deleted"
			return errors.New(errMsg)
		}
		now := time.Now().UTC().Format(time.RFC3339Nano)
		rec.DeletedAt = now
		rec.Version++
		rec.UpdatedAt = now
		rec.AuditChecksum = computeBundleChecksum(rec)
		newRaw, merr := json.Marshal(rec)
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

func detectDirection(locale string) string {
	lang := strings.ToLower(strings.Split(strings.ReplaceAll(locale, "_", "-"), "-")[0])
	if rtlPrefixes[lang] {
		return "rtl"
	}
	return "ltr"
}

func measureGzipSize(msgs map[string]string) (int, error) {
	raw, err := json.Marshal(msgs)
	if err != nil {
		return 0, err
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		return 0, err
	}
	if err := zw.Close(); err != nil {
		return 0, err
	}
	return buf.Len(), nil
}

func (s *Service) publishToCDN(ctx context.Context, tenantID, locale, pack string) (bool, string) {
	if s.cdnEndpoint == "" {
		return true, "CORE33_PROVIDER_UNAVAILABLE"
	}
	payload, _ := json.Marshal(map[string]string{
		"tenant_id": tenantID, "locale": locale, "compliance_pack": pack, "event_type": CloudEventType,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cdnEndpoint, bytes.NewReader(payload))
	if err != nil {
		return true, "CORE33_PROVIDER_UNAVAILABLE"
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.httpClient.Do(ctx, tenantID, req)
	if err != nil {
		return true, "CORE33_PROVIDER_UNAVAILABLE"
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return true, "CORE33_PROVIDER_UNAVAILABLE"
	}
	return false, "CORE33_PUBLISHED"
}

func bundleKey(tenantID, id string) []byte { return []byte(tenantID + "|" + id) }

func computeBundleChecksum(b I18nBundle) string {
	raw := fmt.Sprintf("%s|%s|%s|%s|%s|%d|%d|%s", b.ID, b.TenantID, b.Locale, b.TextDirection, b.CompliancePack, b.GzipSizeBytes, b.Version, b.DeletedAt)
	return crypto.SHA256Hex([]byte(raw))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
