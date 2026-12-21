package f68_secret_vault

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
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
	FeatureCode                = "R28-F68"
	CloudEventType             = "com.aether.r28.encrypted_team_config_secret_vault.v1"
	CanonicalRoute             = "/api/v2/vipro_vpn/encrypted-team-config-secret-vault"
	AliasRoute                 = "/api/v2/vault/team-secrets"
	ProviderCode               = "CORE68"
	ErrCodeProviderUnavailable = "CORE68_PROVIDER_UNAVAILABLE"

	ScopeMeshConfig      = "mesh_config"
	ScopeDNSOverride     = "dns_override"
	ScopeExitCredentials = "exit_credentials"
	ScopeWebhookKey      = "webhook_key"

	maxBodyBytes = 1 << 20
)

var (
	secretsBucket = []byte("f68_team_secrets")
	readRoles     = []string{"admin", "operator", "viewer", "reader"}
	writeRoles    = []string{"admin", "operator"}
)

var (
	errNotFound        = errors.New("team secret entry not found")
	errVersionConflict = errors.New("optimistic locking version conflict")
	errTombstoned      = errors.New("team secret entry is soft-deleted and cannot be resurrected")
)

type Config struct {
	DB                   *bbolt.DB
	Guard                *auth.Guard
	EncryptionKey        []byte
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
	encKey               []byte
	hmacKey              []byte
	idem                 *idempotency.Store
	limiter              *ratelimit.Limiter
	client               *resilienthttp.Client
	allowLoopbackForTest bool
	now                  func() time.Time
	seq                  atomic.Uint64
}

type TeamSecretEntry struct {
	ID                     string     `json:"id"`
	TenantID               string     `json:"tenant_id"`
	SecretName             string     `json:"secret_name"`
	SecretScope            string     `json:"secret_scope"`
	RotationDays           int        `json:"rotation_days"`
	EncryptedSecretPayload string     `json:"encrypted_secret_payload"`
	KMSHealthURL           string     `json:"kms_health_url,omitempty"`
	VaultDigest            string     `json:"vault_digest"`
	VaultSignature         string     `json:"vault_signature"`
	DegradedFallbackUsed   bool       `json:"degraded_fallback_used"`
	LastProbeCode          string     `json:"last_probe_code,omitempty"`
	LastProbeAt            *time.Time `json:"last_probe_at,omitempty"`
	Version                int        `json:"version"`
	CreatedBy              string     `json:"created_by"`
	UpdatedBy              string     `json:"updated_by"`
	CreatedAt              time.Time  `json:"created_at"`
	UpdatedAt              time.Time  `json:"updated_at"`
	DeletedAt              *time.Time `json:"deleted_at,omitempty"`
	DeletedBy              string     `json:"deleted_by,omitempty"`
}

type createSecretRequest struct {
	ID            string `json:"id,omitempty"`
	SecretName    string `json:"secret_name"`
	SecretScope   string `json:"secret_scope"`
	RotationDays  int    `json:"rotation_days"`
	SecretPayload string `json:"secret_payload"`
	KMSHealthURL  string `json:"kms_health_url,omitempty"`
}

type patchSecretRequest struct {
	Version       *int    `json:"version"`
	RotationDays  *int    `json:"rotation_days,omitempty"`
	SecretPayload *string `json:"secret_payload,omitempty"`
	KMSHealthURL  *string `json:"kms_health_url,omitempty"`
}

type probeResponse struct {
	SecretID             string          `json:"secret_id"`
	TenantID             string          `json:"tenant_id"`
	DegradedFallbackUsed bool            `json:"degraded_fallback_used"`
	FallbackCode         string          `json:"fallback_code,omitempty"`
	ProbeStatus          int             `json:"probe_status,omitempty"`
	Entry                TeamSecretEntry `json:"entry"`
}

func NewService(cfg Config) (*Service, error) {
	if cfg.DB == nil {
		return nil, errors.New("bbolt db is required")
	}
	if cfg.Guard == nil {
		return nil, errors.New("auth guard is required")
	}
	if len(cfg.EncryptionKey) != 32 {
		return nil, errors.New("encryption key must be 32 bytes")
	}
	if len(cfg.HMACKey) != 32 {
		return nil, errors.New("hmac key must be 32 bytes")
	}
	if err := cfg.DB.Update(func(tx *bbolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(secretsBucket)
		return err
	}); err != nil {
		return nil, fmt.Errorf("f68: init bucket: %w", err)
	}
	idem := cfg.Idempotency
	if idem == nil {
		var err error
		idem, err = idempotency.NewStore(cfg.DB)
		if err != nil {
			return nil, fmt.Errorf("f68: init idempotency: %w", err)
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
			BaseBackoff:          30 * time.Millisecond,
			AllowLoopbackForTest: cfg.AllowLoopbackForTest,
		})
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &Service{
		db:                   cfg.DB,
		guard:                cfg.Guard,
		encKey:               append([]byte(nil), cfg.EncryptionKey...),
		hmacKey:              append([]byte(nil), cfg.HMACKey...),
		idem:                 idem,
		limiter:              limiter,
		client:               client,
		allowLoopbackForTest: cfg.AllowLoopbackForTest,
		now:                  nowFn,
	}, nil
}

func (s *Service) VerifyVaultSignature(entry TeamSecretEntry) bool {
	digest := computeVaultDigest(entry)
	if subtle.ConstantTimeCompare([]byte(digest), []byte(entry.VaultDigest)) != 1 {
		return false
	}
	mac := hmac.New(sha256.New, s.hmacKey)
	_, _ = mac.Write([]byte(digest))
	expected := hex.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(expected), []byte(entry.VaultSignature)) == 1
}

func (s *Service) DecryptSecretPayload(entry TeamSecretEntry) (string, error) {
	plain, err := crypto.DecryptAESGCM(s.encKey, entry.EncryptedSecretPayload, []byte(entry.TenantID+":"+entry.ID))
	if err != nil {
		return "", err
	}
	return string(plain), nil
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

	parts := splitRelPath(r.URL.Path)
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
	case len(parts) == 2 && parts[1] == "probe" && r.Method == http.MethodPost:
		s.handleProbe(w, r, p, parts[0])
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
		rec, found, err := s.idem.Lookup(p.TenantID, "f68:create", idemKey, rawBody)
		if err != nil {
			auth.WriteJSONError(w, http.StatusConflict, "IDEMPOTENCY_CONFLICT", err.Error())
			return
		}
		if found {
			w.Header().Set("X-Idempotency-Replay", "true")
			writeRawJSON(w, rec.StatusCode, rec.ResponseBody)
			return
		}
	}

	var req createSecretRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	req.SecretName = strings.TrimSpace(req.SecretName)
	req.SecretScope = strings.TrimSpace(req.SecretScope)
	if req.SecretName == "" || strings.TrimSpace(req.SecretPayload) == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "secret_name and secret_payload are required")
		return
	}
	if !isValidScope(req.SecretScope) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_SCOPE", "secret_scope must be mesh_config, dns_override, exit_credentials, or webhook_key")
		return
	}
	if req.RotationDays < 1 || req.RotationDays > 365 {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_ROTATION_DAYS", "rotation_days must be between 1 and 365")
		return
	}
	if strings.TrimSpace(req.KMSHealthURL) != "" {
		if err := validateProbeURL(strings.TrimSpace(req.KMSHealthURL), s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	now := s.now()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("sec-%d-%d", now.Unix(), s.seq.Add(1))
	}
	encPayload, err := crypto.EncryptAESGCM(s.encKey, []byte(req.SecretPayload), []byte(p.TenantID+":"+id))
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "CRYPTO_ERROR", "failed to encrypt secret payload")
		return
	}
	entry := TeamSecretEntry{
		ID:                     id,
		TenantID:               p.TenantID,
		SecretName:             req.SecretName,
		SecretScope:            req.SecretScope,
		RotationDays:           req.RotationDays,
		EncryptedSecretPayload: encPayload,
		KMSHealthURL:           strings.TrimSpace(req.KMSHealthURL),
		Version:                1,
		CreatedBy:              p.ActorID,
		UpdatedBy:              p.ActorID,
		CreatedAt:              now,
		UpdatedAt:              now,
	}
	s.signEntry(&entry)

	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(secretsBucket)
		if raw := b.Get(key); raw != nil {
			var existing TeamSecretEntry
			if json.Unmarshal(raw, &existing) == nil && existing.DeletedAt != nil {
				return errTombstoned
			}
			return errors.New("team secret entry already exists")
		}
		buf, err := json.Marshal(entry)
		if err != nil {
			return err
		}
		return b.Put(key, buf)
	})
	if err != nil {
		if errors.Is(err, errTombstoned) {
			auth.WriteJSONError(w, http.StatusConflict, "SECRET_TOMBSTONED", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusConflict, "SECRET_EXISTS", err.Error())
		return
	}

	respBytes, _ := json.Marshal(entry)
	if idemKey != "" {
		_ = s.idem.Save(p.TenantID, "f68:create", idemKey, rawBody, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) handleList(w http.ResponseWriter, _ *http.Request, p auth.Principal) {
	items := make([]TeamSecretEntry, 0)
	prefix := p.TenantID + ":"
	_ = s.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(secretsBucket).ForEach(func(k, v []byte) error {
			if !strings.HasPrefix(string(k), prefix) {
				return nil
			}
			var entry TeamSecretEntry
			if json.Unmarshal(v, &entry) == nil && entry.DeletedAt == nil {
				items = append(items, entry)
			}
			return nil
		})
	})
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	resp, _ := json.Marshal(map[string]any{"items": items, "count": len(items)})
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handleGet(w http.ResponseWriter, _ *http.Request, p auth.Principal, id string) {
	entry, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	resp, _ := json.Marshal(entry)
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handlePatch(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	rawBody, err := readBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	var req patchSecretRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	if req.Version == nil || *req.Version < 1 {
		auth.WriteJSONError(w, http.StatusBadRequest, "VERSION_REQUIRED", "positive version is required")
		return
	}
	if req.RotationDays != nil && (*req.RotationDays < 1 || *req.RotationDays > 365) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_ROTATION_DAYS", "rotation_days must be between 1 and 365")
		return
	}
	if req.SecretPayload != nil && strings.TrimSpace(*req.SecretPayload) == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_SECRET_PAYLOAD", "secret_payload cannot be empty")
		return
	}
	if req.KMSHealthURL != nil && strings.TrimSpace(*req.KMSHealthURL) != "" {
		if err := validateProbeURL(strings.TrimSpace(*req.KMSHealthURL), s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	var updated TeamSecretEntry
	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(secretsBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur TeamSecretEntry
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		if cur.Version != *req.Version {
			return errVersionConflict
		}
		if req.RotationDays != nil {
			cur.RotationDays = *req.RotationDays
		}
		if req.SecretPayload != nil {
			encPayload, err := crypto.EncryptAESGCM(s.encKey, []byte(*req.SecretPayload), []byte(p.TenantID+":"+id))
			if err != nil {
				return err
			}
			cur.EncryptedSecretPayload = encPayload
		}
		if req.KMSHealthURL != nil {
			cur.KMSHealthURL = strings.TrimSpace(*req.KMSHealthURL)
		}
		cur.Version++
		cur.UpdatedBy = p.ActorID
		cur.UpdatedAt = s.now()
		s.signEntry(&cur)
		buf, err := json.Marshal(cur)
		if err != nil {
			return err
		}
		if err := b.Put(key, buf); err != nil {
			return err
		}
		updated = cur
		return nil
	})
	if err != nil {
		if errors.Is(err, errNotFound) {
			auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
			return
		}
		if errors.Is(err, errVersionConflict) {
			auth.WriteJSONError(w, http.StatusConflict, "VERSION_CONFLICT", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", err.Error())
		return
	}
	resp, _ := json.Marshal(updated)
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handleDelete(w http.ResponseWriter, _ *http.Request, p auth.Principal, id string) {
	key := compositeKey(p.TenantID, id)
	var version int
	err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(secretsBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur TeamSecretEntry
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		now := s.now()
		cur.DeletedAt = &now
		cur.DeletedBy = p.ActorID
		cur.UpdatedAt = now
		cur.UpdatedBy = p.ActorID
		cur.Version++
		version = cur.Version
		buf, err := json.Marshal(cur)
		if err != nil {
			return err
		}
		return b.Put(key, buf)
	})
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	resp, _ := json.Marshal(map[string]any{"id": id, "deleted": true, "version": version})
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handleProbe(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	entry, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	degraded := false
	fallbackCode := ""
	probeStatus := 0

	if entry.KMSHealthURL == "" {
		degraded = true
		fallbackCode = ErrCodeProviderUnavailable
	} else {
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, entry.KMSHealthURL, nil)
		if err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
		resp, doErr := s.client.Do(r.Context(), p.TenantID, req)
		if doErr != nil {
			degraded = true
			fallbackCode = ErrCodeProviderUnavailable
		} else {
			probeStatus = resp.StatusCode
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
				degraded = true
				fallbackCode = ErrCodeProviderUnavailable
			}
		}
	}

	now := s.now()
	key := compositeKey(p.TenantID, id)
	_ = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(secretsBucket)
		raw := b.Get(key)
		if raw == nil {
			return nil
		}
		var cur TeamSecretEntry
		if json.Unmarshal(raw, &cur) != nil || cur.DeletedAt != nil {
			return nil
		}
		cur.DegradedFallbackUsed = degraded
		cur.LastProbeCode = fallbackCode
		cur.LastProbeAt = &now
		cur.Version++
		cur.UpdatedAt = now
		cur.UpdatedBy = p.ActorID
		s.signEntry(&cur)
		if buf, mErr := json.Marshal(cur); mErr == nil {
			_ = b.Put(key, buf)
			entry = cur
		}
		return nil
	})

	out, _ := json.Marshal(probeResponse{
		SecretID:             entry.ID,
		TenantID:             p.TenantID,
		DegradedFallbackUsed: degraded,
		FallbackCode:         fallbackCode,
		ProbeStatus:          probeStatus,
		Entry:                entry,
	})
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Service) loadActive(tenantID, id string) (TeamSecretEntry, error) {
	var entry TeamSecretEntry
	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(secretsBucket).Get(compositeKey(tenantID, id))
		if raw == nil {
			return errNotFound
		}
		if err := json.Unmarshal(raw, &entry); err != nil {
			return err
		}
		if entry.DeletedAt != nil {
			return errNotFound
		}
		return nil
	})
	return entry, err
}

func (s *Service) signEntry(entry *TeamSecretEntry) {
	digest := computeVaultDigest(*entry)
	entry.VaultDigest = digest
	mac := hmac.New(sha256.New, s.hmacKey)
	_, _ = mac.Write([]byte(digest))
	entry.VaultSignature = hex.EncodeToString(mac.Sum(nil))
}

func computeVaultDigest(entry TeamSecretEntry) string {
	canonical := fmt.Sprintf("%s|%s|%s|%s|%d|%s|%d",
		entry.TenantID, entry.ID, entry.SecretName, entry.SecretScope, entry.RotationDays, entry.EncryptedSecretPayload, entry.Version)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

func isValidScope(scope string) bool {
	switch scope {
	case ScopeMeshConfig, ScopeDNSOverride, ScopeExitCredentials, ScopeWebhookKey:
		return true
	default:
		return false
	}
}

func compositeKey(tenantID, id string) []byte {
	return []byte(tenantID + ":" + id)
}

func validateProbeURL(raw string, allowLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("kms_health_url must be a valid http or https URL")
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") && !allowLoopback {
		return errors.New("SSRF blocked: localhost is not permitted")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsPrivate() {
			return errors.New("SSRF blocked: private or link-local IP is not permitted")
		}
		if ip.IsLoopback() && !allowLoopback {
			return errors.New("SSRF blocked: loopback IP is not permitted")
		}
	}
	return nil
}

func splitRelPath(fullPath string) []string {
	rel := fullPath
	for _, pfx := range []string{CanonicalRoute, AliasRoute} {
		if strings.HasPrefix(fullPath, pfx) {
			rel = strings.TrimPrefix(fullPath, pfx)
			break
		}
	}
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
	data, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBodyBytes {
		return nil, errors.New("request body too large")
	}
	return data, nil
}

func writeRawJSON(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
