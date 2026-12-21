package f65_openwrt_image

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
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
	FeatureCode                = "R28-F65"
	CloudEventType             = "com.aether.r28.openwrt_gl_inet_travel_router_image.v1"
	CanonicalRoute             = "/api/v2/vipro_vpn/openwrt-gl-inet-travel-router-image"
	AliasRoute                 = "/api/v2/routers/openwrt-image"
	ProviderCode               = "CORE65"
	ErrCodeProviderUnavailable = "CORE65_PROVIDER_UNAVAILABLE"

	ModelGLMT3000       = "gl-mt3000"
	ModelGLAXT1800      = "gl-axt1800"
	ModelGLMT6000       = "gl-mt6000"
	ModelOpenWrtGeneric = "openwrt-generic"

	VerifyStatePending  = "pending"
	VerifyStateVerified = "verified"
	VerifyStateDegraded = "degraded"

	maxRequestBodyBytes = 1 << 20
)

var (
	imagesBucket = []byte("f65_openwrt_images")
	readRoles    = []string{"admin", "operator", "viewer", "reader"}
	writeRoles   = []string{"admin", "operator"}
)

var (
	errNotFound        = errors.New("router image release not found")
	errVersionConflict = errors.New("optimistic locking version conflict")
	errTombstoned      = errors.New("router image release is soft-deleted and cannot be resurrected")
)

type Config struct {
	DB                   *bbolt.DB
	Guard                *auth.Guard
	SigningPrivateKey    ed25519.PrivateKey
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

type RouterImageRelease struct {
	ID                   string     `json:"id"`
	TenantID             string     `json:"tenant_id"`
	ReleaseName          string     `json:"release_name"`
	RouterModel          string     `json:"router_model"`
	OpenWrtVersion       string     `json:"openwrt_version"`
	ImageSHA256          string     `json:"image_sha256"`
	MirrorURL            string     `json:"mirror_url,omitempty"`
	VerifyState          string     `json:"verify_state"`
	ManifestDigest       string     `json:"manifest_digest"`
	ManifestSignature    string     `json:"manifest_signature"`
	DegradedFallbackUsed bool       `json:"degraded_fallback_used"`
	LastVerifyCode       string     `json:"last_verify_code,omitempty"`
	LastVerifyAt         *time.Time `json:"last_verify_at,omitempty"`
	Version              int        `json:"version"`
	CreatedBy            string     `json:"created_by"`
	UpdatedBy            string     `json:"updated_by"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
	DeletedAt            *time.Time `json:"deleted_at,omitempty"`
	DeletedBy            string     `json:"deleted_by,omitempty"`
}

type createImageRequest struct {
	ID             string `json:"id,omitempty"`
	ReleaseName    string `json:"release_name"`
	RouterModel    string `json:"router_model"`
	OpenWrtVersion string `json:"openwrt_version"`
	ImageSHA256    string `json:"image_sha256"`
	MirrorURL      string `json:"mirror_url,omitempty"`
}

type patchImageRequest struct {
	Version        *int    `json:"version"`
	ReleaseName    *string `json:"release_name,omitempty"`
	RouterModel    *string `json:"router_model,omitempty"`
	OpenWrtVersion *string `json:"openwrt_version,omitempty"`
	ImageSHA256    *string `json:"image_sha256,omitempty"`
	MirrorURL      *string `json:"mirror_url,omitempty"`
}

type verifyImageRequest struct {
	MirrorURL string `json:"mirror_url,omitempty"`
}

type verifyImageResponse struct {
	ReleaseID            string             `json:"release_id"`
	TenantID             string             `json:"tenant_id"`
	RouterModel          string             `json:"router_model"`
	VerifyState          string             `json:"verify_state"`
	DegradedFallbackUsed bool               `json:"degraded_fallback_used"`
	FallbackCode         string             `json:"fallback_code,omitempty"`
	ProbeStatus          int                `json:"probe_status,omitempty"`
	Release              RouterImageRelease `json:"release"`
}

func NewService(cfg Config) (*Service, error) {
	if cfg.DB == nil {
		return nil, errors.New("bbolt db is required")
	}
	if cfg.Guard == nil {
		return nil, errors.New("auth guard is required")
	}
	priv := cfg.SigningPrivateKey
	var pub ed25519.PublicKey
	if len(priv) == 0 {
		var err error
		pub, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("f65: generate ed25519 key: %w", err)
		}
	} else {
		if len(priv) != ed25519.PrivateKeySize {
			return nil, errors.New("signing private key must be 64-byte Ed25519 key")
		}
		pub = priv.Public().(ed25519.PublicKey)
	}

	if err := cfg.DB.Update(func(tx *bbolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(imagesBucket)
		return err
	}); err != nil {
		return nil, fmt.Errorf("f65: init bucket: %w", err)
	}

	idem := cfg.Idempotency
	if idem == nil {
		var err error
		idem, err = idempotency.NewStore(cfg.DB)
		if err != nil {
			return nil, fmt.Errorf("f65: init idempotency: %w", err)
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
		privKey:              priv,
		pubKey:               pub,
		idem:                 idem,
		limiter:              limiter,
		client:               client,
		allowLoopbackForTest: cfg.AllowLoopbackForTest,
		now:                  nowFn,
	}, nil
}

func (s *Service) VerifyManifestSignature(rel RouterImageRelease) bool {
	digest := computeManifestDigest(rel)
	if digest != rel.ManifestDigest {
		return false
	}
	return crypto.VerifyEd25519(s.pubKey, []byte(digest), rel.ManifestSignature)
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
	case len(parts) == 2 && parts[1] == "verify" && r.Method == http.MethodPost:
		s.handleVerify(w, r, p, parts[0])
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
		rec, found, err := s.idem.Lookup(p.TenantID, "f65:create", idemKey, rawBody)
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

	var req createImageRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	req.ReleaseName = strings.TrimSpace(req.ReleaseName)
	req.RouterModel = strings.TrimSpace(req.RouterModel)
	req.OpenWrtVersion = strings.TrimSpace(req.OpenWrtVersion)
	req.ImageSHA256 = strings.ToLower(strings.TrimSpace(req.ImageSHA256))
	req.MirrorURL = strings.TrimSpace(req.MirrorURL)

	if req.ReleaseName == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_RELEASE_NAME", "release_name is required")
		return
	}
	if !isValidRouterModel(req.RouterModel) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_ROUTER_MODEL", "router_model must be one of gl-mt3000, gl-axt1800, gl-mt6000, or openwrt-generic")
		return
	}
	if req.OpenWrtVersion == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_OPENWRT_VERSION", "openwrt_version is required")
		return
	}
	if !isValidSHA256Hex(req.ImageSHA256) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_IMAGE_SHA256", "image_sha256 must be a 64-character hex string")
		return
	}
	if req.MirrorURL != "" {
		if err := validateMirrorURL(req.MirrorURL, s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_MIRROR_URL", err.Error())
			return
		}
	}

	now := s.now()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("img-%d-%d", now.Unix(), s.seq.Add(1))
	}
	rel := RouterImageRelease{
		ID:             id,
		TenantID:       p.TenantID,
		ReleaseName:    req.ReleaseName,
		RouterModel:    req.RouterModel,
		OpenWrtVersion: req.OpenWrtVersion,
		ImageSHA256:    req.ImageSHA256,
		MirrorURL:      req.MirrorURL,
		VerifyState:    VerifyStatePending,
		Version:        1,
		CreatedBy:      p.ActorID,
		UpdatedBy:      p.ActorID,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	s.signRelease(&rel)

	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(imagesBucket)
		if raw := b.Get(key); raw != nil {
			var existing RouterImageRelease
			if json.Unmarshal(raw, &existing) == nil && existing.DeletedAt != nil {
				return errTombstoned
			}
			return errors.New("router image release already exists")
		}
		buf, err := json.Marshal(rel)
		if err != nil {
			return err
		}
		return b.Put(key, buf)
	})
	if err != nil {
		if errors.Is(err, errTombstoned) {
			auth.WriteJSONError(w, http.StatusConflict, "RELEASE_TOMBSTONED", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusConflict, "RELEASE_EXISTS", err.Error())
		return
	}

	respBytes, _ := json.Marshal(rel)
	if idemKey != "" {
		_ = s.idem.Save(p.TenantID, "f65:create", idemKey, rawBody, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) handleList(w http.ResponseWriter, _ *http.Request, p auth.Principal) {
	items := make([]RouterImageRelease, 0)
	prefix := p.TenantID + ":"
	_ = s.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(imagesBucket).ForEach(func(k, v []byte) error {
			if !strings.HasPrefix(string(k), prefix) {
				return nil
			}
			var rel RouterImageRelease
			if json.Unmarshal(v, &rel) == nil && rel.DeletedAt == nil {
				items = append(items, rel)
			}
			return nil
		})
	})
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	resp, _ := json.Marshal(map[string]any{"items": items, "count": len(items)})
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handleGet(w http.ResponseWriter, _ *http.Request, p auth.Principal, id string) {
	rel, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	resp, _ := json.Marshal(rel)
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handlePatch(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	rawBody, err := readBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	var req patchImageRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	if req.Version == nil || *req.Version < 1 {
		auth.WriteJSONError(w, http.StatusBadRequest, "VERSION_REQUIRED", "positive version is required")
		return
	}
	if req.ReleaseName != nil && strings.TrimSpace(*req.ReleaseName) == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_RELEASE_NAME", "release_name cannot be empty")
		return
	}
	if req.RouterModel != nil && !isValidRouterModel(strings.TrimSpace(*req.RouterModel)) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_ROUTER_MODEL", "router_model must be one of gl-mt3000, gl-axt1800, gl-mt6000, or openwrt-generic")
		return
	}
	if req.OpenWrtVersion != nil && strings.TrimSpace(*req.OpenWrtVersion) == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_OPENWRT_VERSION", "openwrt_version cannot be empty")
		return
	}
	if req.ImageSHA256 != nil && !isValidSHA256Hex(strings.ToLower(strings.TrimSpace(*req.ImageSHA256))) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_IMAGE_SHA256", "image_sha256 must be a 64-character hex string")
		return
	}
	if req.MirrorURL != nil && strings.TrimSpace(*req.MirrorURL) != "" {
		if err := validateMirrorURL(strings.TrimSpace(*req.MirrorURL), s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_MIRROR_URL", err.Error())
			return
		}
	}

	var updated RouterImageRelease
	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(imagesBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur RouterImageRelease
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		if cur.Version != *req.Version {
			return errVersionConflict
		}
		if req.ReleaseName != nil {
			cur.ReleaseName = strings.TrimSpace(*req.ReleaseName)
		}
		if req.RouterModel != nil {
			cur.RouterModel = strings.TrimSpace(*req.RouterModel)
		}
		if req.OpenWrtVersion != nil {
			cur.OpenWrtVersion = strings.TrimSpace(*req.OpenWrtVersion)
		}
		if req.ImageSHA256 != nil {
			cur.ImageSHA256 = strings.ToLower(strings.TrimSpace(*req.ImageSHA256))
			cur.VerifyState = VerifyStatePending
		}
		if req.MirrorURL != nil {
			cur.MirrorURL = strings.TrimSpace(*req.MirrorURL)
		}
		cur.Version++
		cur.UpdatedBy = p.ActorID
		cur.UpdatedAt = s.now()
		s.signRelease(&cur)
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
		switch {
		case errors.Is(err, errNotFound):
			auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		case errors.Is(err, errVersionConflict):
			auth.WriteJSONError(w, http.StatusConflict, "VERSION_CONFLICT", err.Error())
		default:
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_RELEASE", err.Error())
		}
		return
	}
	resp, _ := json.Marshal(updated)
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handleDelete(w http.ResponseWriter, _ *http.Request, p auth.Principal, id string) {
	key := compositeKey(p.TenantID, id)
	var version int
	err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(imagesBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur RouterImageRelease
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

func (s *Service) handleVerify(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	rel, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}

	mirrorURL := rel.MirrorURL
	if r.Body != nil {
		rawBody, readErr := readBody(r)
		if readErr == nil && len(strings.TrimSpace(string(rawBody))) > 0 {
			var req verifyImageRequest
			if err := json.Unmarshal(rawBody, &req); err != nil {
				auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
				return
			}
			if trimmed := strings.TrimSpace(req.MirrorURL); trimmed != "" {
				if err := validateMirrorURL(trimmed, s.allowLoopbackForTest); err != nil {
					auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_MIRROR_URL", err.Error())
					return
				}
				mirrorURL = trimmed
			}
		}
	}

	degraded := false
	fallbackCode := ""
	probeStatus := 0

	if mirrorURL == "" {
		degraded = true
		fallbackCode = ErrCodeProviderUnavailable
	} else {
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, mirrorURL, nil)
		if err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_MIRROR_URL", err.Error())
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
		b := tx.Bucket(imagesBucket)
		raw := b.Get(key)
		if raw == nil {
			return nil
		}
		var cur RouterImageRelease
		if json.Unmarshal(raw, &cur) != nil || cur.DeletedAt != nil {
			return nil
		}
		cur.DegradedFallbackUsed = degraded
		cur.LastVerifyCode = fallbackCode
		cur.LastVerifyAt = &now
		if degraded {
			cur.VerifyState = VerifyStateDegraded
		} else {
			cur.VerifyState = VerifyStateVerified
		}
		cur.Version++
		cur.UpdatedAt = now
		cur.UpdatedBy = p.ActorID
		s.signRelease(&cur)
		if buf, mErr := json.Marshal(cur); mErr == nil {
			_ = b.Put(key, buf)
			rel = cur
		}
		return nil
	})

	out, _ := json.Marshal(verifyImageResponse{
		ReleaseID:            rel.ID,
		TenantID:             p.TenantID,
		RouterModel:          rel.RouterModel,
		VerifyState:          rel.VerifyState,
		DegradedFallbackUsed: degraded,
		FallbackCode:         fallbackCode,
		ProbeStatus:          probeStatus,
		Release:              rel,
	})
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Service) loadActive(tenantID, id string) (RouterImageRelease, error) {
	var rel RouterImageRelease
	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(imagesBucket).Get(compositeKey(tenantID, id))
		if raw == nil {
			return errNotFound
		}
		if err := json.Unmarshal(raw, &rel); err != nil {
			return err
		}
		if rel.DeletedAt != nil {
			return errNotFound
		}
		return nil
	})
	return rel, err
}

func (s *Service) signRelease(rel *RouterImageRelease) {
	digest := computeManifestDigest(*rel)
	rel.ManifestDigest = digest
	rel.ManifestSignature = crypto.SignEd25519(s.privKey, []byte(digest))
}

func computeManifestDigest(rel RouterImageRelease) string {
	canonical := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s|%d",
		rel.TenantID, rel.ID, rel.ReleaseName, rel.RouterModel,
		rel.OpenWrtVersion, rel.ImageSHA256, rel.VerifyState, rel.Version)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

func isValidRouterModel(model string) bool {
	return model == ModelGLMT3000 || model == ModelGLAXT1800 || model == ModelGLMT6000 || model == ModelOpenWrtGeneric
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func compositeKey(tenantID, id string) []byte {
	return []byte(tenantID + ":" + id)
}

func validateMirrorURL(raw string, allowLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("mirror_url must be a valid http or https URL")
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
	data, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxRequestBodyBytes {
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
