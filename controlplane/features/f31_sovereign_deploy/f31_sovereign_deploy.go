package f31_sovereign_deploy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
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
	FeatureID = "R28-F31"
	// ServiceTier classifies this feature within the control plane.
	ServiceTier = "Core-Unique"
	// APIVersion is the internal contract version for F31.
	APIVersion = "internal.core.v1"
	// CloudEventType is the canonical CloudEvent type emitted on bundle state changes.
	CloudEventType = "com.aether.r28.air_gapped_sovereign_docker_helm_bundle.v1"
	// ProviderCode is the resilient HTTP provider code for optional remote attestation probes.
	ProviderCode = "CORE31"

	// CanonicalRoute is the primary HTTP route for air-gapped sovereign bundle operations.
	CanonicalRoute = "/api/v2/vipro_vpn/air-gapped-sovereign-docker-helm-bundle"
	// AliasRoute is the shorthand HTTP alias for air-gapped sovereign bundle operations.
	AliasRoute = "/api/v2/deploy/sovereign"

	// DegradedReasonProviderUnavailable is emitted when offline reconciliation fallback is engaged.
	DegradedReasonProviderUnavailable = "CORE31_PROVIDER_UNAVAILABLE"

	idempotencyScopeCreate = "f31:bundle:create"
	maxBodyBytes           = 1 << 20 // 1 MiB
)

var (
	bucketBundles       = []byte("f31_bundles")
	bucketReconcileLogs = []byte("f31_reconcile_logs")
	bucketSigningKeys   = []byte("f31_signing_keys")
	bucketEvents        = []byte("f31_events")
	signerKeyName       = []byte("ed25519_bundle_signer_v1")

	writeRoles = []string{"admin", "operator", "release_manager"}
	readRoles  = []string{"admin", "operator", "release_manager", "viewer", "auditor"}

	disallowedPublicRegistries = []string{
		"docker.io",
		"index.docker.io",
		"registry-1.docker.io",
		"ghcr.io",
		"gcr.io",
		"us.gcr.io",
		"eu.gcr.io",
		"asia.gcr.io",
		"quay.io",
		"public.ecr.aws",
		"registry.k8s.io",
		"k8s.gcr.io",
		"mcr.microsoft.com",
	}

	validTransitions = map[string]map[string]bool{
		"pending": {
			"verified":    true,
			"rolled_back": true,
		},
		"verified": {
			"reconciled":  true,
			"rolled_back": true,
		},
		"reconciled": {
			"rolled_back": true,
		},
		"rolled_back": {},
	}
)

// ImageRef represents a single container image reference inside a sovereign bundle.
type ImageRef struct {
	Name       string `json:"name"`
	Registry   string `json:"registry"`
	Repository string `json:"repository"`
	Tag        string `json:"tag,omitempty"`
	Digest     string `json:"digest"`
	FullRef    string `json:"full_ref,omitempty"`
}

// SBOMComponent represents a deterministic CycloneDX-style software bill of materials entry.
type SBOMComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
	PURL    string `json:"purl"`
	SHA256  string `json:"sha256"`
}

// SBOMDocument is a deterministic offline SBOM generated for each sovereign bundle.
type SBOMDocument struct {
	BOMFormat      string          `json:"bomFormat"`
	SpecVersion    string          `json:"specVersion"`
	ReleaseVersion string          `json:"releaseVersion"`
	Components     []SBOMComponent `json:"components"`
}

// CloudEvent is an outbox event persisted alongside state mutations.
type CloudEvent struct {
	SpecVersion     string         `json:"specversion"`
	ID              string         `json:"id"`
	Source          string         `json:"source"`
	Type            string         `json:"type"`
	Subject         string         `json:"subject"`
	Time            time.Time      `json:"time"`
	DataContentType string         `json:"datacontenttype"`
	TenantID        string         `json:"tenant_id"`
	Data            map[string]any `json:"data"`
}

// ReconcileLogEntry captures an immutable GitOps reconciliation transition.
type ReconcileLogEntry struct {
	LogID                string    `json:"log_id"`
	BundleID             string    `json:"bundle_id"`
	TenantID             string    `json:"tenant_id"`
	FromStatus           string    `json:"from_status"`
	ToStatus             string    `json:"to_status"`
	BundleVersion        int64     `json:"bundle_version"`
	ActorID              string    `json:"actor_id"`
	DegradedFallbackUsed bool      `json:"degraded_fallback_used"`
	DegradedReason       string    `json:"degraded_reason,omitempty"`
	CloudEventID         string    `json:"cloudevent_id"`
	CloudEventType       string    `json:"cloudevent_type"`
	AuditChecksum        string    `json:"audit_checksum"`
	Note                 string    `json:"note,omitempty"`
	ReconciledAt         time.Time `json:"reconciled_at"`
}

// BundleRecord is the persisted bbolt record for an air-gapped sovereign Docker/Helm bundle.
type BundleRecord struct {
	ID                   string       `json:"id"`
	TenantID             string       `json:"tenant_id"`
	ReleaseVersion       string       `json:"release_version"`
	BundleName           string       `json:"bundle_name"`
	HelmChart            string       `json:"helm_chart"`
	HelmVersion          string       `json:"helm_version"`
	AirgapMode           string       `json:"airgap_mode"`
	AirgapStrict         bool         `json:"airgap_strict"`
	EgressZeroValidated  bool         `json:"egress_zero_validated"`
	Status               string       `json:"status"`
	Images               []ImageRef   `json:"images"`
	SBOM                 SBOMDocument `json:"sbom"`
	SBOMSHA256           string       `json:"sbom_sha256"`
	ManifestSHA256       string       `json:"manifest_sha256"`
	SignatureEd25519     string       `json:"signature_ed25519"`
	SignerPublicKey      string       `json:"signer_public_key"`
	SignatureVerified    bool         `json:"signature_verified"`
	DegradedFallbackUsed bool         `json:"degraded_fallback_used"`
	DegradedReason       string       `json:"degraded_reason,omitempty"`
	AttestationURL       string       `json:"attestation_url,omitempty"`
	IdempotencyKey       string       `json:"idempotency_key,omitempty"`
	AuditChecksum        string       `json:"audit_checksum"`
	Version              int64        `json:"version"`
	CreatedBy            string       `json:"created_by"`
	UpdatedBy            string       `json:"updated_by"`
	CreatedAt            time.Time    `json:"created_at"`
	UpdatedAt            time.Time    `json:"updated_at"`
	DeletedAt            *time.Time   `json:"deleted_at,omitempty"`
}

// CreateBundleRequest is the POST payload for generating a signed sovereign bundle.
type CreateBundleRequest struct {
	ID             string     `json:"id,omitempty"`
	ReleaseVersion string     `json:"release_version"`
	BundleName     string     `json:"bundle_name,omitempty"`
	HelmChart      string     `json:"helm_chart"`
	HelmVersion    string     `json:"helm_version"`
	AirgapMode     string     `json:"airgap_mode,omitempty"`
	AirgapStrict   *bool      `json:"airgap_strict,omitempty"`
	Images         []ImageRef `json:"images"`
	AttestationURL string     `json:"attestation_url,omitempty"`
}

// ReconcileBundleRequest is the PATCH payload for optimistic-locked GitOps state promotion.
type ReconcileBundleRequest struct {
	ID               string `json:"id,omitempty"`
	TargetStatus     string `json:"target_status"`
	Version          int64  `json:"version"`
	ProbeAttestation bool   `json:"probe_attestation,omitempty"`
	AttestationURL   string `json:"attestation_url,omitempty"`
	Note             string `json:"note,omitempty"`
}

// Config configures the F31 sovereign deploy feature service.
type Config struct {
	RateLimitPerSec      float64
	RateLimitBurst       int
	AttestationURL       string
	AllowLoopbackForTest bool
	Now                  func() time.Time
}

type persistedKeyPair struct {
	PublicKeyHex  string `json:"public_key_hex"`
	PrivateKeyHex string `json:"private_key_hex"`
}

// Service implements R28-F31 Air-Gapped Sovereign Docker/Helm Bundle management.
type Service struct {
	db            *bbolt.DB
	guard         *auth.Guard
	idem          *idempotency.Store
	limiter       *ratelimit.Limiter
	httpClient    *resilienthttp.Client
	pubKey        ed25519.PublicKey
	privKey       ed25519.PrivateKey
	defaultAttest string
	now           func() time.Time
}

// NewService creates a new persistent F31 service backed by bbolt.
func NewService(db *bbolt.DB, guard *auth.Guard, idem *idempotency.Store, cfg Config) (*Service, error) {
	if db == nil {
		return nil, errors.New("f31: bbolt db is required")
	}
	if guard == nil {
		return nil, errors.New("f31: auth guard is required")
	}
	if idem == nil {
		return nil, errors.New("f31: idempotency store is required")
	}

	rate := cfg.RateLimitPerSec
	if rate <= 0 {
		rate = 20
	}
	burst := cfg.RateLimitBurst
	if burst <= 0 {
		burst = 40
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	if err := db.Update(func(tx *bbolt.Tx) error {
		for _, b := range [][]byte{bucketBundles, bucketReconcileLogs, bucketSigningKeys, bucketEvents} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("f31: init buckets: %w", err)
	}

	pub, priv, err := loadOrCreateSigner(db)
	if err != nil {
		return nil, err
	}

	httpClient := resilienthttp.NewClient(resilienthttp.Config{
		ProviderCode:         ProviderCode,
		ConnectTimeout:       1500 * time.Millisecond,
		RequestTimeout:       5 * time.Second,
		MaxRetries:           3,
		FailureLimit:         5,
		Window:               30 * time.Second,
		BaseBackoff:          50 * time.Millisecond,
		AllowLoopbackForTest: cfg.AllowLoopbackForTest,
	})

	return &Service{
		db:            db,
		guard:         guard,
		idem:          idem,
		limiter:       ratelimit.NewLimiter(rate, burst),
		httpClient:    httpClient,
		pubKey:        pub,
		privKey:       priv,
		defaultAttest: strings.TrimSpace(cfg.AttestationURL),
		now:           nowFn,
	}, nil
}

func loadOrCreateSigner(db *bbolt.DB) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	var pub ed25519.PublicKey
	var priv ed25519.PrivateKey

	err := db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketSigningKeys)
		existing := b.Get(signerKeyName)
		if len(existing) > 0 {
			var kp persistedKeyPair
			if err := json.Unmarshal(existing, &kp); err != nil {
				return fmt.Errorf("f31: decode signer keypair: %w", err)
			}
			pubBytes, err := hex.DecodeString(kp.PublicKeyHex)
			if err != nil {
				return fmt.Errorf("f31: decode signer public key: %w", err)
			}
			privBytes, err := hex.DecodeString(kp.PrivateKeyHex)
			if err != nil {
				return fmt.Errorf("f31: decode signer private key: %w", err)
			}
			if len(pubBytes) != ed25519.PublicKeySize || len(privBytes) != ed25519.PrivateKeySize {
				return errors.New("f31: persisted signer keypair has invalid length")
			}
			pub = ed25519.PublicKey(pubBytes)
			priv = ed25519.PrivateKey(privBytes)
			return nil
		}

		genPub, genPriv, err := crypto.GenerateEd25519KeyPair()
		if err != nil {
			return fmt.Errorf("f31: generate ed25519 keypair: %w", err)
		}
		kp := persistedKeyPair{
			PublicKeyHex:  hex.EncodeToString(genPub),
			PrivateKeyHex: hex.EncodeToString(genPriv),
		}
		raw, err := json.Marshal(kp)
		if err != nil {
			return fmt.Errorf("f31: encode signer keypair: %w", err)
		}
		if err := b.Put(signerKeyName, raw); err != nil {
			return fmt.Errorf("f31: persist signer keypair: %w", err)
		}
		pub = genPub
		priv = genPriv
		return nil
	})
	return pub, priv, err
}

// RegisterRoutes registers canonical and alias routes with role-based auth middleware.
func (s *Service) RegisterRoutes(mux *http.ServeMux) {
	for _, base := range []string{CanonicalRoute, AliasRoute} {
		mux.Handle(base, s.dispatchHandler())
		mux.Handle(base+"/", s.dispatchHandler())
	}
}

func (s *Service) dispatchHandler() http.Handler {
	readHandler := s.guard.Middleware(readRoles, http.HandlerFunc(s.handleRead))
	writeHandler := s.guard.Middleware(writeRoles, http.HandlerFunc(s.handleWrite))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		switch r.Method {
		case http.MethodGet:
			readHandler.ServeHTTP(w, r)
		case http.MethodPost, http.MethodPatch, http.MethodDelete:
			writeHandler.ServeHTTP(w, r)
		default:
			auth.WriteJSONError(w, http.StatusMethodNotAllowed, "CORE31_METHOD_NOT_ALLOWED", "method not allowed")
		}
	})
}

func (s *Service) handleRead(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok || p.TenantID == "" {
		auth.WriteJSONError(w, http.StatusUnauthorized, "CORE31_UNAUTHORIZED", "authenticated principal required")
		return
	}
	if !s.checkRateLimit(w, p.TenantID) {
		return
	}

	id := extractID(r)
	if id != "" {
		s.handleGetByID(w, p, id)
		return
	}
	s.handleList(w, p)
}

func (s *Service) handleWrite(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok || p.TenantID == "" {
		auth.WriteJSONError(w, http.StatusUnauthorized, "CORE31_UNAUTHORIZED", "authenticated principal required")
		return
	}
	if !s.checkRateLimit(w, p.TenantID) {
		return
	}

	switch r.Method {
	case http.MethodPost:
		s.handleCreate(w, r, p)
	case http.MethodPatch:
		s.handleReconcile(w, r, p)
	case http.MethodDelete:
		s.handleDelete(w, r, p)
	default:
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "CORE31_METHOD_NOT_ALLOWED", "method not allowed")
	}
}

func (s *Service) checkRateLimit(w http.ResponseWriter, tenantID string) bool {
	allowed, retryAfter := s.limiter.Allow(tenantID)
	if allowed {
		return true
	}
	secs := int(retryAfter.Round(time.Second).Seconds())
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	auth.WriteJSONError(w, http.StatusTooManyRequests, "CORE31_RATE_LIMITED", "tenant rate limit exceeded")
	return false
}

func (s *Service) handleCreate(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "CORE31_BAD_REQUEST", "failed to read request body")
		return
	}
	if len(rawBody) > maxBodyBytes {
		auth.WriteJSONError(w, http.StatusRequestEntityTooLarge, "CORE31_BODY_TOO_LARGE", "request body exceeds 1 MiB")
		return
	}

	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idemKey != "" {
		rec, found, err := s.idem.Lookup(p.TenantID, idempotencyScopeCreate, idemKey, rawBody)
		if err != nil {
			auth.WriteJSONError(w, http.StatusConflict, "CORE31_IDEMPOTENCY_CONFLICT", err.Error())
			return
		}
		if found {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Idempotent-Replay", "true")
			w.WriteHeader(rec.StatusCode)
			_, _ = w.Write(rec.ResponseBody)
			return
		}
	}

	var req CreateBundleRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "CORE31_INVALID_JSON", "invalid JSON payload")
		return
	}

	req.ReleaseVersion = strings.TrimSpace(req.ReleaseVersion)
	req.HelmChart = strings.TrimSpace(req.HelmChart)
	req.HelmVersion = strings.TrimSpace(req.HelmVersion)
	req.BundleName = strings.TrimSpace(req.BundleName)
	req.AttestationURL = strings.TrimSpace(req.AttestationURL)
	if req.ReleaseVersion == "" || req.HelmChart == "" || req.HelmVersion == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "CORE31_VALIDATION_ERROR", "release_version, helm_chart, and helm_version are required")
		return
	}
	if len(req.Images) == 0 {
		auth.WriteJSONError(w, http.StatusBadRequest, "CORE31_VALIDATION_ERROR", "at least one container image is required")
		return
	}

	airgapStrict := true
	if req.AirgapStrict != nil {
		airgapStrict = *req.AirgapStrict
	}
	airgapMode := strings.ToLower(strings.TrimSpace(req.AirgapMode))
	if airgapMode == "" {
		if airgapStrict {
			airgapMode = "strict"
		} else {
			airgapMode = "hybrid"
		}
	}
	switch airgapMode {
	case "strict", "hybrid", "offline_verified":
	default:
		auth.WriteJSONError(w, http.StatusBadRequest, "CORE31_VALIDATION_ERROR", "airgap_mode must be strict, hybrid, or offline_verified")
		return
	}

	normalizedImages, err := validateAndNormalizeImages(req.Images, airgapStrict)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "CORE31_AIRGAP_POLICY_VIOLATION", err.Error())
		return
	}

	if req.BundleName == "" {
		req.BundleName = req.HelmChart + "-" + req.ReleaseVersion
	}

	now := s.now()
	bundleID := strings.TrimSpace(req.ID)
	if bundleID == "" {
		bundleID = "bnd-" + crypto.SHA256Hex([]byte(fmt.Sprintf("%s|%s|%s|%d", p.TenantID, req.ReleaseVersion, req.HelmChart, now.UnixNano())))[:16]
	}

	sbomDoc, sbomSHA := buildDeterministicSBOM(req.ReleaseVersion, normalizedImages)
	manifestPayload := buildSigningPayload(bundleID, p.TenantID, req.ReleaseVersion, req.HelmChart, req.HelmVersion, airgapMode, airgapStrict, sbomSHA, normalizedImages)
	manifestSHA := crypto.SHA256Hex(manifestPayload)
	sig := crypto.SignEd25519(s.privKey, manifestPayload)
	sigVerified := crypto.VerifyEd25519(s.pubKey, manifestPayload, sig)

	attestURL := req.AttestationURL
	if attestURL == "" {
		attestURL = s.defaultAttest
	}

	record := BundleRecord{
		ID:                  bundleID,
		TenantID:            p.TenantID,
		ReleaseVersion:      req.ReleaseVersion,
		BundleName:          req.BundleName,
		HelmChart:           req.HelmChart,
		HelmVersion:         req.HelmVersion,
		AirgapMode:          airgapMode,
		AirgapStrict:        airgapStrict,
		EgressZeroValidated: airgapStrict,
		Status:              "pending",
		Images:              normalizedImages,
		SBOM:                sbomDoc,
		SBOMSHA256:          sbomSHA,
		ManifestSHA256:      manifestSHA,
		SignatureEd25519:    sig,
		SignerPublicKey:     hex.EncodeToString(s.pubKey),
		SignatureVerified:   sigVerified,
		AttestationURL:      attestURL,
		IdempotencyKey:      idemKey,
		Version:             1,
		CreatedBy:           p.ActorID,
		UpdatedBy:           p.ActorID,
		CreatedAt:           now,
		UpdatedAt:           now,
	}
	record.AuditChecksum = computeAuditChecksum(record)

	evt := s.newCloudEvent(p.TenantID, record, "bundle.created", now)
	logEntry := ReconcileLogEntry{
		LogID:          "log-" + crypto.SHA256Hex([]byte(fmt.Sprintf("%s|%s|1|%d", p.TenantID, record.ID, now.UnixNano())))[:16],
		BundleID:       record.ID,
		TenantID:       p.TenantID,
		FromStatus:     "",
		ToStatus:       record.Status,
		BundleVersion:  record.Version,
		ActorID:        p.ActorID,
		CloudEventID:   evt.ID,
		CloudEventType: CloudEventType,
		AuditChecksum:  record.AuditChecksum,
		Note:           "signed air-gapped bundle manifest generated",
		ReconciledAt:   now,
	}

	if err := s.db.Update(func(tx *bbolt.Tx) error {
		bBundles := tx.Bucket(bucketBundles)
		key := tenantKey(p.TenantID, record.ID)
		if existing := bBundles.Get(key); len(existing) > 0 {
			return errors.New("bundle already exists")
		}
		bRaw, err := json.Marshal(record)
		if err != nil {
			return err
		}
		if err := bBundles.Put(key, bRaw); err != nil {
			return err
		}
		if err := putReconcileLogAndEvent(tx, logEntry, evt); err != nil {
			return err
		}
		return nil
	}); err != nil {
		if strings.Contains(err.Error(), "already exists") {
			auth.WriteJSONError(w, http.StatusConflict, "CORE31_ALREADY_EXISTS", "bundle with this id already exists")
			return
		}
		auth.WriteJSONError(w, http.StatusInternalServerError, "CORE31_STORAGE_ERROR", "failed to persist bundle")
		return
	}

	respBytes, err := json.Marshal(map[string]any{
		"bundle":     record,
		"cloudevent": evt,
	})
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "CORE31_ENCODE_ERROR", "failed to encode response")
		return
	}

	if idemKey != "" {
		if err := s.idem.Save(p.TenantID, idempotencyScopeCreate, idemKey, rawBody, http.StatusCreated, respBytes, idempotency.DefaultTTL); err != nil {
			auth.WriteJSONError(w, http.StatusInternalServerError, "CORE31_IDEMPOTENCY_SAVE_ERROR", "failed to save idempotency record")
			return
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(respBytes)
}

func (s *Service) handleGetByID(w http.ResponseWriter, p auth.Principal, id string) {
	var record BundleRecord
	var logs []ReconcileLogEntry

	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(bucketBundles).Get(tenantKey(p.TenantID, id))
		if len(raw) == 0 {
			return errNotFound
		}
		if err := json.Unmarshal(raw, &record); err != nil {
			return err
		}
		if record.DeletedAt != nil {
			return errNotFound
		}
		prefix := []byte(p.TenantID + "\x00" + id + "\x00")
		c := tx.Bucket(bucketReconcileLogs).Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var entry ReconcileLogEntry
			if err := json.Unmarshal(v, &entry); err == nil {
				logs = append(logs, entry)
			}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, errNotFound) {
			auth.WriteJSONError(w, http.StatusNotFound, "CORE31_NOT_FOUND", "bundle not found")
			return
		}
		auth.WriteJSONError(w, http.StatusInternalServerError, "CORE31_STORAGE_ERROR", "failed to load bundle")
		return
	}

	if logs == nil {
		logs = []ReconcileLogEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"bundle":         record,
		"reconcile_logs": logs,
	})
}

func (s *Service) handleList(w http.ResponseWriter, p auth.Principal) {
	var items []BundleRecord
	err := s.db.View(func(tx *bbolt.Tx) error {
		prefix := []byte(p.TenantID + "\x00")
		c := tx.Bucket(bucketBundles).Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var rec BundleRecord
			if err := json.Unmarshal(v, &rec); err != nil {
				continue
			}
			if rec.DeletedAt != nil {
				continue
			}
			items = append(items, rec)
		}
		return nil
	})
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "CORE31_STORAGE_ERROR", "failed to list bundles")
		return
	}
	if items == nil {
		items = []BundleRecord{}
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].CreatedAt.After(items[j].CreatedAt)
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items,
		"count": len(items),
	})
}

func (s *Service) handleReconcile(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "CORE31_BAD_REQUEST", "failed to read request body")
		return
	}
	if len(rawBody) > maxBodyBytes {
		auth.WriteJSONError(w, http.StatusRequestEntityTooLarge, "CORE31_BODY_TOO_LARGE", "request body exceeds 1 MiB")
		return
	}

	var req ReconcileBundleRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "CORE31_INVALID_JSON", "invalid JSON payload")
		return
	}

	id := extractID(r)
	if id == "" {
		id = strings.TrimSpace(req.ID)
	}
	if id == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "CORE31_VALIDATION_ERROR", "bundle id is required")
		return
	}
	req.TargetStatus = strings.ToLower(strings.TrimSpace(req.TargetStatus))
	if req.TargetStatus == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "CORE31_VALIDATION_ERROR", "target_status is required")
		return
	}
	if req.Version < 1 {
		auth.WriteJSONError(w, http.StatusBadRequest, "CORE31_VALIDATION_ERROR", "version >= 1 is required for optimistic locking")
		return
	}

	var current BundleRecord
	err = s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(bucketBundles).Get(tenantKey(p.TenantID, id))
		if len(raw) == 0 {
			return errNotFound
		}
		if err := json.Unmarshal(raw, &current); err != nil {
			return err
		}
		if current.DeletedAt != nil {
			return errNotFound
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, errNotFound) {
			auth.WriteJSONError(w, http.StatusNotFound, "CORE31_NOT_FOUND", "bundle not found")
			return
		}
		auth.WriteJSONError(w, http.StatusInternalServerError, "CORE31_STORAGE_ERROR", "failed to load bundle")
		return
	}

	if current.Version != req.Version {
		auth.WriteJSONError(w, http.StatusConflict, "CORE31_VERSION_CONFLICT", fmt.Sprintf("expected version %d, got %d", current.Version, req.Version))
		return
	}

	allowedNext, exists := validTransitions[current.Status]
	if !exists || !allowedNext[req.TargetStatus] {
		auth.WriteJSONError(w, http.StatusConflict, "CORE31_INVALID_TRANSITION", fmt.Sprintf("cannot transition bundle from %s to %s", current.Status, req.TargetStatus))
		return
	}

	if !s.VerifyBundleSignature(current) {
		auth.WriteJSONError(w, http.StatusConflict, "CORE31_SIGNATURE_INVALID", "bundle Ed25519 signature verification failed")
		return
	}

	degradedUsed := false
	degradedReason := ""
	attestURL := strings.TrimSpace(req.AttestationURL)
	if attestURL == "" {
		attestURL = current.AttestationURL
	}
	if req.ProbeAttestation || (attestURL != "" && (req.TargetStatus == "verified" || req.TargetStatus == "reconciled")) {
		if attestURL == "" {
			degradedUsed = true
			degradedReason = DegradedReasonProviderUnavailable
		} else if probeErr := s.probeRemoteAttestation(r.Context(), p.TenantID, attestURL); probeErr != nil {
			degradedUsed = true
			degradedReason = DegradedReasonProviderUnavailable
		}
	}

	fromStatus := current.Status
	now := s.now()
	current.Status = req.TargetStatus
	current.DegradedFallbackUsed = degradedUsed
	current.DegradedReason = degradedReason
	current.SignatureVerified = true
	current.Version++
	current.UpdatedBy = p.ActorID
	current.UpdatedAt = now
	current.AuditChecksum = computeAuditChecksum(current)

	evt := s.newCloudEvent(p.TenantID, current, "bundle."+current.Status, now)
	logEntry := ReconcileLogEntry{
		LogID:                "log-" + crypto.SHA256Hex([]byte(fmt.Sprintf("%s|%s|%d|%d", p.TenantID, current.ID, current.Version, now.UnixNano())))[:16],
		BundleID:             current.ID,
		TenantID:             p.TenantID,
		FromStatus:           fromStatus,
		ToStatus:             current.Status,
		BundleVersion:        current.Version,
		ActorID:              p.ActorID,
		DegradedFallbackUsed: degradedUsed,
		DegradedReason:       degradedReason,
		CloudEventID:         evt.ID,
		CloudEventType:       CloudEventType,
		AuditChecksum:        current.AuditChecksum,
		Note:                 strings.TrimSpace(req.Note),
		ReconciledAt:         now,
	}

	err = s.db.Update(func(tx *bbolt.Tx) error {
		bBundles := tx.Bucket(bucketBundles)
		key := tenantKey(p.TenantID, current.ID)
		rawExisting := bBundles.Get(key)
		if len(rawExisting) == 0 {
			return errNotFound
		}
		var latest BundleRecord
		if err := json.Unmarshal(rawExisting, &latest); err != nil {
			return err
		}
		if latest.DeletedAt != nil {
			return errNotFound
		}
		if latest.Version != req.Version {
			return errVersionConflict
		}
		rawUpdated, err := json.Marshal(current)
		if err != nil {
			return err
		}
		if err := bBundles.Put(key, rawUpdated); err != nil {
			return err
		}
		return putReconcileLogAndEvent(tx, logEntry, evt)
	})
	if err != nil {
		if errors.Is(err, errNotFound) {
			auth.WriteJSONError(w, http.StatusNotFound, "CORE31_NOT_FOUND", "bundle not found")
			return
		}
		if errors.Is(err, errVersionConflict) {
			auth.WriteJSONError(w, http.StatusConflict, "CORE31_VERSION_CONFLICT", "concurrent modification detected")
			return
		}
		auth.WriteJSONError(w, http.StatusInternalServerError, "CORE31_STORAGE_ERROR", "failed to update bundle")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"bundle":                 current,
		"reconcile_log":          logEntry,
		"cloudevent":             evt,
		"degraded_fallback_used": degradedUsed,
		"degraded_reason":        degradedReason,
	})
}

func (s *Service) handleDelete(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	id := extractID(r)
	if id == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "CORE31_VALIDATION_ERROR", "bundle id is required")
		return
	}

	now := s.now()
	var deleted BundleRecord
	err := s.db.Update(func(tx *bbolt.Tx) error {
		bBundles := tx.Bucket(bucketBundles)
		key := tenantKey(p.TenantID, id)
		raw := bBundles.Get(key)
		if len(raw) == 0 {
			return errNotFound
		}
		if err := json.Unmarshal(raw, &deleted); err != nil {
			return err
		}
		if deleted.DeletedAt != nil {
			return errNotFound
		}
		deleted.DeletedAt = &now
		deleted.Version++
		deleted.UpdatedBy = p.ActorID
		deleted.UpdatedAt = now
		deleted.AuditChecksum = computeAuditChecksum(deleted)

		updatedRaw, err := json.Marshal(deleted)
		if err != nil {
			return err
		}
		if err := bBundles.Put(key, updatedRaw); err != nil {
			return err
		}
		evt := s.newCloudEvent(p.TenantID, deleted, "bundle.deleted", now)
		evtRaw, err := json.Marshal(evt)
		if err != nil {
			return err
		}
		return tx.Bucket(bucketEvents).Put(tenantKey(p.TenantID, evt.ID), evtRaw)
	})
	if err != nil {
		if errors.Is(err, errNotFound) {
			auth.WriteJSONError(w, http.StatusNotFound, "CORE31_NOT_FOUND", "bundle not found")
			return
		}
		auth.WriteJSONError(w, http.StatusInternalServerError, "CORE31_STORAGE_ERROR", "failed to delete bundle")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":    true,
		"id":         deleted.ID,
		"version":    deleted.Version,
		"deleted_at": deleted.DeletedAt,
	})
}

// VerifyBundleSignature verifies the Ed25519 cryptographic signature of a bundle record.
func (s *Service) VerifyBundleSignature(rec BundleRecord) bool {
	pubBytes, err := hex.DecodeString(rec.SignerPublicKey)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return false
	}
	if strings.TrimSpace(rec.SignatureEd25519) == "" {
		return false
	}
	payload := buildSigningPayload(
		rec.ID,
		rec.TenantID,
		rec.ReleaseVersion,
		rec.HelmChart,
		rec.HelmVersion,
		rec.AirgapMode,
		rec.AirgapStrict,
		rec.SBOMSHA256,
		rec.Images,
	)
	return crypto.VerifyEd25519(ed25519.PublicKey(pubBytes), payload, rec.SignatureEd25519)
}

func (s *Service) probeRemoteAttestation(ctx context.Context, tenantID, attestURL string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, attestURL, nil)
	if err != nil {
		return err
	}
	resp, err := s.httpClient.Do(ctx, tenantID, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("attestation probe returned status %d", resp.StatusCode)
	}
	return nil
}

func (s *Service) newCloudEvent(tenantID string, rec BundleRecord, action string, now time.Time) CloudEvent {
	evtID := "evt-" + crypto.SHA256Hex([]byte(fmt.Sprintf("%s|%s|%s|%d|%d", tenantID, rec.ID, action, rec.Version, now.UnixNano())))[:16]
	return CloudEvent{
		SpecVersion:     "1.0",
		ID:              evtID,
		Source:          "/internal/core/v1/" + FeatureID,
		Type:            CloudEventType,
		Subject:         rec.ID,
		Time:            now,
		DataContentType: "application/json",
		TenantID:        tenantID,
		Data: map[string]any{
			"action":                 action,
			"bundle_id":              rec.ID,
			"release_version":        rec.ReleaseVersion,
			"status":                 rec.Status,
			"airgap_mode":            rec.AirgapMode,
			"version":                rec.Version,
			"sbom_sha256":            rec.SBOMSHA256,
			"manifest_sha256":        rec.ManifestSHA256,
			"audit_checksum":         rec.AuditChecksum,
			"degraded_fallback_used": rec.DegradedFallbackUsed,
			"degraded_reason":        rec.DegradedReason,
		},
	}
}

func validateAndNormalizeImages(images []ImageRef, airgapStrict bool) ([]ImageRef, error) {
	out := make([]ImageRef, 0, len(images))
	for i, img := range images {
		reg := strings.ToLower(strings.TrimSpace(img.Registry))
		repo := strings.TrimSpace(img.Repository)
		name := strings.TrimSpace(img.Name)
		tag := strings.TrimSpace(img.Tag)
		digest := strings.ToLower(strings.TrimSpace(img.Digest))

		if reg == "" && repo == "" && strings.TrimSpace(img.FullRef) != "" {
			parsedReg, parsedRepo, parsedTag, parsedDigest := parseFullImageRef(img.FullRef)
			reg, repo, tag, digest = parsedReg, parsedRepo, parsedTag, parsedDigest
		}
		if repo == "" {
			return nil, fmt.Errorf("image[%d]: repository is required", i)
		}
		if name == "" {
			name = repo
		}

		if airgapStrict {
			if strings.EqualFold(tag, "latest") {
				return nil, fmt.Errorf("image[%d] (%s): unpinned :latest tag is forbidden in airgap_strict mode", i, name)
			}
			if !isValidSHA256Digest(digest) {
				return nil, fmt.Errorf("image[%d] (%s): pinned sha256 digest (@sha256:<64 hex>) is required in airgap_strict mode", i, name)
			}
			if isPublicExternalRegistry(reg) {
				return nil, fmt.Errorf("image[%d] (%s): public external registry %q is forbidden in airgap_strict mode", i, name, reg)
			}
		}

		fullRef := repo
		if reg != "" {
			fullRef = reg + "/" + repo
		}
		if tag != "" {
			fullRef += ":" + tag
		}
		if digest != "" {
			fullRef += "@" + digest
		}

		out = append(out, ImageRef{
			Name:       name,
			Registry:   reg,
			Repository: repo,
			Tag:        tag,
			Digest:     digest,
			FullRef:    fullRef,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Registry != out[j].Registry {
			return out[i].Registry < out[j].Registry
		}
		if out[i].Repository != out[j].Repository {
			return out[i].Repository < out[j].Repository
		}
		return out[i].Digest < out[j].Digest
	})
	return out, nil
}

func parseFullImageRef(ref string) (registry, repo, tag, digest string) {
	ref = strings.TrimSpace(ref)
	if idx := strings.Index(ref, "@"); idx >= 0 {
		digest = strings.ToLower(strings.TrimSpace(ref[idx+1:]))
		ref = ref[:idx]
	}
	if slashIdx := strings.Index(ref, "/"); slashIdx >= 0 {
		candidateHost := ref[:slashIdx]
		if strings.Contains(candidateHost, ".") || strings.Contains(candidateHost, ":") || candidateHost == "localhost" {
			registry = strings.ToLower(candidateHost)
			repo = ref[slashIdx+1:]
		} else {
			repo = ref
		}
	} else {
		repo = ref
	}
	if colonIdx := strings.LastIndex(repo, ":"); colonIdx >= 0 {
		tag = repo[colonIdx+1:]
		repo = repo[:colonIdx]
	}
	return registry, repo, tag, digest
}

func isValidSHA256Digest(d string) bool {
	if !strings.HasPrefix(d, "sha256:") {
		return false
	}
	hexPart := strings.TrimPrefix(d, "sha256:")
	if len(hexPart) != 64 {
		return false
	}
	_, err := hex.DecodeString(hexPart)
	return err == nil
}

func isPublicExternalRegistry(reg string) bool {
	if reg == "" {
		return true
	}
	host := reg
	if h, _, err := net.SplitHostPort(reg); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSpace(host))
	for _, pub := range disallowedPublicRegistries {
		if host == pub || strings.HasSuffix(host, "."+pub) {
			return true
		}
	}
	return false
}

func buildDeterministicSBOM(releaseVersion string, images []ImageRef) (SBOMDocument, string) {
	components := make([]SBOMComponent, 0, len(images))
	for _, img := range images {
		shaHex := strings.TrimPrefix(img.Digest, "sha256:")
		components = append(components, SBOMComponent{
			Type:    "container",
			Name:    img.Name,
			Version: releaseVersion,
			PURL:    fmt.Sprintf("pkg:oci/%s@%s?repository_url=%s/%s", img.Name, img.Digest, img.Registry, img.Repository),
			SHA256:  shaHex,
		})
	}
	doc := SBOMDocument{
		BOMFormat:      "CycloneDX",
		SpecVersion:    "1.5",
		ReleaseVersion: releaseVersion,
		Components:     components,
	}
	raw, _ := json.Marshal(doc)
	return doc, crypto.SHA256Hex(raw)
}

func buildSigningPayload(id, tenantID, releaseVersion, helmChart, helmVersion, airgapMode string, airgapStrict bool, sbomSHA string, images []ImageRef) []byte {
	digests := make([]string, 0, len(images))
	for _, img := range images {
		digests = append(digests, img.Registry+"/"+img.Repository+"@"+img.Digest)
	}
	sort.Strings(digests)
	canonical := strings.Join([]string{
		id,
		tenantID,
		releaseVersion,
		helmChart,
		helmVersion,
		airgapMode,
		strconv.FormatBool(airgapStrict),
		sbomSHA,
		strings.Join(digests, ","),
	}, "|")
	return []byte(canonical)
}

func computeAuditChecksum(rec BundleRecord) string {
	payload := fmt.Sprintf("%s|%s|%s|%s|%s|%d|%s|%s|%t|%s",
		rec.ID,
		rec.TenantID,
		rec.ReleaseVersion,
		rec.Status,
		rec.AirgapMode,
		rec.Version,
		rec.SBOMSHA256,
		rec.ManifestSHA256,
		rec.DegradedFallbackUsed,
		rec.DegradedReason,
	)
	return crypto.SHA256Hex([]byte(payload))
}

func putReconcileLogAndEvent(tx *bbolt.Tx, entry ReconcileLogEntry, evt CloudEvent) error {
	logRaw, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	logKey := []byte(entry.TenantID + "\x00" + entry.BundleID + "\x00" + entry.LogID)
	if err := tx.Bucket(bucketReconcileLogs).Put(logKey, logRaw); err != nil {
		return err
	}
	evtRaw, err := json.Marshal(evt)
	if err != nil {
		return err
	}
	return tx.Bucket(bucketEvents).Put(tenantKey(evt.TenantID, evt.ID), evtRaw)
}

func extractID(r *http.Request) string {
	if q := strings.TrimSpace(r.URL.Query().Get("id")); q != "" {
		return q
	}
	path := r.URL.Path
	for _, base := range []string{CanonicalRoute + "/", AliasRoute + "/"} {
		if strings.HasPrefix(path, base) {
			id := strings.Trim(strings.TrimPrefix(path, base), "/")
			if id != "" {
				return id
			}
		}
	}
	return ""
}

func tenantKey(tenantID, id string) []byte {
	return []byte(tenantID + "\x00" + id)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

var (
	errNotFound        = errors.New("bundle not found")
	errVersionConflict = errors.New("version conflict")
)
