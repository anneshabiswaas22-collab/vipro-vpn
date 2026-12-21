package f79_ai_copilot_registry

import (
	"crypto/ed25519"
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
	FeatureCode                = "R28-F79"
	CloudEventType             = "com.aether.r28.open_weight_ai_model_policy_copilot.v1"
	CanonicalRoute             = "/api/v2/vipro_vpn/open-weight-ai-model-policy-copilot"
	AliasRoute                 = "/api/v2/ai/copilot-registry"
	ProviderCode               = "CORE79"
	ErrCodeProviderUnavailable = "CORE79_PROVIDER_UNAVAILABLE"

	LicenseApache20     = "apache_2_0"
	LicenseMIT          = "mit"
	LicenseGemmaTerms   = "gemma_terms"
	LicenseResearchOnly = "research_only"

	QuantFP16 = "fp16"
	QuantQ8_0 = "q8_0"
	QuantQ4KM = "q4_k_m"
	QuantINT4 = "int4"

	MinContextTokens = 1024
	MaxContextTokens = 2097152

	maxBodyBytes = 1 << 20
)

var (
	modelsBucket = []byte("f79_copilot_models")
	readRoles    = []string{"admin", "operator", "viewer", "reader"}
	writeRoles   = []string{"admin", "operator"}
)

var (
	errNotFound        = errors.New("copilot model entry not found")
	errVersionConflict = errors.New("optimistic locking version conflict")
	errTombstoned      = errors.New("copilot model entry is soft-deleted and cannot be resurrected")
)

type Config struct {
	DB                   *bbolt.DB
	Guard                *auth.Guard
	SigningPrivKey       ed25519.PrivateKey
	Idempotency          *idempotency.Store
	Limiter              *ratelimit.Limiter
	HTTPClient           *resilienthttp.Client
	AllowLoopbackForTest bool
	Now                  func() time.Time
}

type Service struct {
	db                   *bbolt.DB
	guard                *auth.Guard
	privKey              ed25519.PrivateKey
	pubKey               ed25519.PublicKey
	idem                 *idempotency.Store
	limiter              *ratelimit.Limiter
	client               *resilienthttp.Client
	allowLoopbackForTest bool
	now                  func() time.Time
	seq                  atomic.Uint64
}

type CopilotModelEntry struct {
	ID                   string     `json:"id"`
	TenantID             string     `json:"tenant_id"`
	ModelName            string     `json:"model_name"`
	LicenseTier          string     `json:"license_tier"`
	Quantization         string     `json:"quantization"`
	MaxContextTokens     int        `json:"max_context_tokens"`
	InferenceEndpointURL string     `json:"inference_endpoint_url,omitempty"`
	AttestationDigest    string     `json:"attestation_digest"`
	AttestationSignature string     `json:"attestation_signature"`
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

type createModelRequest struct {
	ID                   string `json:"id,omitempty"`
	ModelName            string `json:"model_name"`
	LicenseTier          string `json:"license_tier"`
	Quantization         string `json:"quantization"`
	MaxContextTokens     int    `json:"max_context_tokens"`
	InferenceEndpointURL string `json:"inference_endpoint_url,omitempty"`
}

type patchModelRequest struct {
	Version              *int    `json:"version"`
	ModelName            *string `json:"model_name,omitempty"`
	LicenseTier          *string `json:"license_tier,omitempty"`
	Quantization         *string `json:"quantization,omitempty"`
	MaxContextTokens     *int    `json:"max_context_tokens,omitempty"`
	InferenceEndpointURL *string `json:"inference_endpoint_url,omitempty"`
}

type probeResponse struct {
	ModelID              string            `json:"model_id"`
	TenantID             string            `json:"tenant_id"`
	DegradedFallbackUsed bool              `json:"degraded_fallback_used"`
	FallbackCode         string            `json:"fallback_code,omitempty"`
	ProbeStatus          int               `json:"probe_status,omitempty"`
	Model                CopilotModelEntry `json:"model"`
}

func NewService(cfg Config) (*Service, error) {
	if cfg.DB == nil {
		return nil, errors.New("bbolt db is required")
	}
	if cfg.Guard == nil {
		return nil, errors.New("auth guard is required")
	}
	if len(cfg.SigningPrivKey) != ed25519.PrivateKeySize {
		return nil, errors.New("ed25519 signing private key is required")
	}
	if err := cfg.DB.Update(func(tx *bbolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(modelsBucket)
		return err
	}); err != nil {
		return nil, fmt.Errorf("f79: init bucket: %w", err)
	}
	idem := cfg.Idempotency
	if idem == nil {
		var err error
		idem, err = idempotency.NewStore(cfg.DB)
		if err != nil {
			return nil, fmt.Errorf("f79: init idempotency: %w", err)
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
	priv := append(ed25519.PrivateKey(nil), cfg.SigningPrivKey...)
	pub := priv.Public().(ed25519.PublicKey)
	return &Service{
		db:                   cfg.DB,
		guard:                cfg.Guard,
		privKey:              priv,
		pubKey:               pub,
		idem:                 idem,
		limiter:              limiter,
		client:               client,
		allowLoopbackForTest: cfg.AllowLoopbackForTest,
		now:                  nowFn,
	}, nil
}

func (s *Service) VerifyModelAttestation(entry CopilotModelEntry) bool {
	digest := computeAttestationDigest(entry)
	if subtle.ConstantTimeCompare([]byte(digest), []byte(entry.AttestationDigest)) != 1 {
		return false
	}
	return crypto.VerifyEd25519(s.pubKey, []byte(digest), entry.AttestationSignature)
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
		rec, found, err := s.idem.Lookup(p.TenantID, "f79:create", idemKey, rawBody)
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

	var req createModelRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	req.ModelName = strings.TrimSpace(req.ModelName)
	req.LicenseTier = strings.TrimSpace(req.LicenseTier)
	req.Quantization = strings.TrimSpace(req.Quantization)
	req.InferenceEndpointURL = strings.TrimSpace(req.InferenceEndpointURL)

	if req.ModelName == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "model_name is required")
		return
	}
	if !isValidLicenseTier(req.LicenseTier) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_LICENSE_TIER", "license_tier must be apache_2_0, mit, gemma_terms, or research_only")
		return
	}
	if !isValidQuantization(req.Quantization) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_QUANTIZATION", "quantization must be fp16, q8_0, q4_k_m, or int4")
		return
	}
	if !isValidContextTokens(req.MaxContextTokens) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_CONTEXT_TOKENS", "max_context_tokens must be between 1024 and 2097152")
		return
	}
	if req.InferenceEndpointURL != "" {
		if err := validateProbeURL(req.InferenceEndpointURL, s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_ENDPOINT_URL", err.Error())
			return
		}
	}

	now := s.now()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("cml-%d-%d", now.Unix(), s.seq.Add(1))
	}
	entry := CopilotModelEntry{
		ID:                   id,
		TenantID:             p.TenantID,
		ModelName:            req.ModelName,
		LicenseTier:          req.LicenseTier,
		Quantization:         req.Quantization,
		MaxContextTokens:     req.MaxContextTokens,
		InferenceEndpointURL: req.InferenceEndpointURL,
		Version:              1,
		CreatedBy:            p.ActorID,
		UpdatedBy:            p.ActorID,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	s.signModel(&entry)

	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(modelsBucket)
		if raw := b.Get(key); raw != nil {
			var existing CopilotModelEntry
			if json.Unmarshal(raw, &existing) == nil && existing.DeletedAt != nil {
				return errTombstoned
			}
			return errors.New("copilot model entry already exists")
		}
		buf, err := json.Marshal(entry)
		if err != nil {
			return err
		}
		return b.Put(key, buf)
	})
	if err != nil {
		if errors.Is(err, errTombstoned) {
			auth.WriteJSONError(w, http.StatusConflict, "MODEL_TOMBSTONED", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusConflict, "MODEL_EXISTS", err.Error())
		return
	}

	respBytes, _ := json.Marshal(entry)
	if idemKey != "" {
		_ = s.idem.Save(p.TenantID, "f79:create", idemKey, rawBody, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) handleList(w http.ResponseWriter, _ *http.Request, p auth.Principal) {
	items := make([]CopilotModelEntry, 0)
	prefix := p.TenantID + ":"
	_ = s.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(modelsBucket).ForEach(func(k, v []byte) error {
			if !strings.HasPrefix(string(k), prefix) {
				return nil
			}
			var item CopilotModelEntry
			if json.Unmarshal(v, &item) == nil && item.DeletedAt == nil {
				items = append(items, item)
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
	var req patchModelRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	if req.Version == nil || *req.Version < 1 {
		auth.WriteJSONError(w, http.StatusBadRequest, "VERSION_REQUIRED", "positive version is required")
		return
	}
	if req.ModelName != nil && strings.TrimSpace(*req.ModelName) == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "model_name cannot be empty")
		return
	}
	if req.LicenseTier != nil && !isValidLicenseTier(strings.TrimSpace(*req.LicenseTier)) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_LICENSE_TIER", "license_tier must be apache_2_0, mit, gemma_terms, or research_only")
		return
	}
	if req.Quantization != nil && !isValidQuantization(strings.TrimSpace(*req.Quantization)) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_QUANTIZATION", "quantization must be fp16, q8_0, q4_k_m, or int4")
		return
	}
	if req.MaxContextTokens != nil && !isValidContextTokens(*req.MaxContextTokens) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_CONTEXT_TOKENS", "max_context_tokens must be between 1024 and 2097152")
		return
	}
	if req.InferenceEndpointURL != nil && strings.TrimSpace(*req.InferenceEndpointURL) != "" {
		if err := validateProbeURL(strings.TrimSpace(*req.InferenceEndpointURL), s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_ENDPOINT_URL", err.Error())
			return
		}
	}

	var updated CopilotModelEntry
	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(modelsBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur CopilotModelEntry
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		if cur.Version != *req.Version {
			return errVersionConflict
		}
		if req.ModelName != nil {
			cur.ModelName = strings.TrimSpace(*req.ModelName)
		}
		if req.LicenseTier != nil {
			cur.LicenseTier = strings.TrimSpace(*req.LicenseTier)
		}
		if req.Quantization != nil {
			cur.Quantization = strings.TrimSpace(*req.Quantization)
		}
		if req.MaxContextTokens != nil {
			cur.MaxContextTokens = *req.MaxContextTokens
		}
		if req.InferenceEndpointURL != nil {
			cur.InferenceEndpointURL = strings.TrimSpace(*req.InferenceEndpointURL)
		}
		cur.Version++
		cur.UpdatedBy = p.ActorID
		cur.UpdatedAt = s.now()
		s.signModel(&cur)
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
		b := tx.Bucket(modelsBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur CopilotModelEntry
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

	if entry.InferenceEndpointURL == "" {
		degraded = true
		fallbackCode = ErrCodeProviderUnavailable
	} else if err := validateProbeURL(entry.InferenceEndpointURL, s.allowLoopbackForTest); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_ENDPOINT_URL", err.Error())
		return
	} else {
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, entry.InferenceEndpointURL, nil)
		if err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_ENDPOINT_URL", err.Error())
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
		b := tx.Bucket(modelsBucket)
		raw := b.Get(key)
		if raw == nil {
			return nil
		}
		var cur CopilotModelEntry
		if json.Unmarshal(raw, &cur) != nil || cur.DeletedAt != nil {
			return nil
		}
		cur.DegradedFallbackUsed = degraded
		cur.LastProbeCode = fallbackCode
		cur.LastProbeAt = &now
		cur.Version++
		cur.UpdatedAt = now
		cur.UpdatedBy = p.ActorID
		s.signModel(&cur)
		if buf, mErr := json.Marshal(cur); mErr == nil {
			_ = b.Put(key, buf)
			entry = cur
		}
		return nil
	})

	out, _ := json.Marshal(probeResponse{
		ModelID:              entry.ID,
		TenantID:             p.TenantID,
		DegradedFallbackUsed: degraded,
		FallbackCode:         fallbackCode,
		ProbeStatus:          probeStatus,
		Model:                entry,
	})
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Service) loadActive(tenantID, id string) (CopilotModelEntry, error) {
	var entry CopilotModelEntry
	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(modelsBucket).Get(compositeKey(tenantID, id))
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

func (s *Service) signModel(entry *CopilotModelEntry) {
	digest := computeAttestationDigest(*entry)
	entry.AttestationDigest = digest
	entry.AttestationSignature = crypto.SignEd25519(s.privKey, []byte(digest))
}

func computeAttestationDigest(entry CopilotModelEntry) string {
	canonical := fmt.Sprintf("%s|%s|%s|%s|%s|%d|%d",
		entry.TenantID, entry.ID, entry.ModelName, entry.LicenseTier, entry.Quantization, entry.MaxContextTokens, entry.Version)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

func isValidLicenseTier(tier string) bool {
	switch tier {
	case LicenseApache20, LicenseMIT, LicenseGemmaTerms, LicenseResearchOnly:
		return true
	default:
		return false
	}
}

func isValidQuantization(q string) bool {
	switch q {
	case QuantFP16, QuantQ8_0, QuantQ4KM, QuantINT4:
		return true
	default:
		return false
	}
}

func isValidContextTokens(n int) bool {
	return n >= MinContextTokens && n <= MaxContextTokens
}

func compositeKey(tenantID, id string) []byte {
	return []byte(tenantID + ":" + id)
}

func validateProbeURL(raw string, allowLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("inference_endpoint_url must be a valid http or https URL")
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
