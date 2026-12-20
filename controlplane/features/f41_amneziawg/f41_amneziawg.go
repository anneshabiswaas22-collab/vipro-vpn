package f41_amneziawg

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
	FeatureCode                = "R28-F41"
	CloudEventType             = "com.aether.r28.amneziawg_2_0_anti_dpi_transport.v1"
	CanonicalRoute             = "/api/v2/vipro_vpn/amneziawg-2-0-anti-dpi-transport"
	AliasRoute                 = "/api/v2/transport/amneziawg"
	ProviderCode               = "CORE41"
	ErrCodeProviderUnavailable = "CORE41_PROVIDER_UNAVAILABLE"

	maxRequestBodyBytes = 1 << 20
)

var (
	profilesBucket = []byte("f41_amneziawg_profiles")
	probesBucket   = []byte("f41_amneziawg_probes")
	readRoles      = []string{"admin", "operator", "viewer", "reader"}
	writeRoles     = []string{"admin", "operator"}
)

var (
	errNotFound        = errors.New("amneziawg profile not found")
	errVersionConflict = errors.New("optimistic locking version conflict")
	errTombstoned      = errors.New("amneziawg profile is soft-deleted and cannot be resurrected")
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

type AmneziaWGProfile struct {
	ID                   string     `json:"id"`
	TenantID             string     `json:"tenant_id"`
	ProfileName          string     `json:"profile_name"`
	Jc                   int        `json:"jc"`
	Jmin                 int        `json:"jmin"`
	Jmax                 int        `json:"jmax"`
	S1                   int        `json:"s1"`
	S2                   int        `json:"s2"`
	H1                   uint32     `json:"h1"`
	H2                   uint32     `json:"h2"`
	H3                   uint32     `json:"h3"`
	H4                   uint32     `json:"h4"`
	AdaptivePMTU         int        `json:"adaptive_pmtu"`
	EncryptedPSK         string     `json:"encrypted_psk"`
	ProfileDigest        string     `json:"profile_digest"`
	ProfileSignature     string     `json:"profile_signature"`
	TunerProbeURL        string     `json:"tuner_probe_url,omitempty"`
	DPIBypassRateBPS     int        `json:"dpi_bypass_rate_bps"`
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

type createProfileRequest struct {
	ID            string `json:"id,omitempty"`
	ProfileName   string `json:"profile_name"`
	Jc            int    `json:"jc"`
	Jmin          int    `json:"jmin"`
	Jmax          int    `json:"jmax"`
	S1            int    `json:"s1"`
	S2            int    `json:"s2"`
	H1            uint32 `json:"h1"`
	H2            uint32 `json:"h2"`
	H3            uint32 `json:"h3"`
	H4            uint32 `json:"h4"`
	PreSharedKey  string `json:"pre_shared_key"`
	TunerProbeURL string `json:"tuner_probe_url,omitempty"`
}

type patchProfileRequest struct {
	Version       *int    `json:"version"`
	Jc            *int    `json:"jc,omitempty"`
	Jmin          *int    `json:"jmin,omitempty"`
	Jmax          *int    `json:"jmax,omitempty"`
	S1            *int    `json:"s1,omitempty"`
	S2            *int    `json:"s2,omitempty"`
	TunerProbeURL *string `json:"tuner_probe_url,omitempty"`
}

type tuneResponse struct {
	ProfileID            string           `json:"profile_id"`
	TenantID             string           `json:"tenant_id"`
	AdaptivePMTU         int              `json:"adaptive_pmtu"`
	DPIBypassRateBPS     int              `json:"dpi_bypass_rate_bps"`
	DegradedFallbackUsed bool             `json:"degraded_fallback_used"`
	FallbackCode         string           `json:"fallback_code,omitempty"`
	ProbeStatus          int              `json:"probe_status,omitempty"`
	Profile              AmneziaWGProfile `json:"profile"`
}

func NewService(cfg Config) (*Service, error) {
	if cfg.DB == nil {
		return nil, errors.New("bbolt db is required")
	}
	if cfg.Guard == nil {
		return nil, errors.New("auth guard is required")
	}
	if len(cfg.EncryptionKey) != 32 {
		return nil, errors.New("encryption key must be 32 bytes (AES-256-GCM)")
	}
	if len(cfg.HMACKey) != 32 {
		return nil, errors.New("hmac key must be 32 bytes")
	}

	if err := cfg.DB.Update(func(tx *bbolt.Tx) error {
		if _, err := tx.CreateBucketIfNotExists(profilesBucket); err != nil {
			return err
		}
		_, err := tx.CreateBucketIfNotExists(probesBucket)
		return err
	}); err != nil {
		return nil, fmt.Errorf("f41: init buckets: %w", err)
	}

	idem := cfg.Idempotency
	if idem == nil {
		var err error
		idem, err = idempotency.NewStore(cfg.DB)
		if err != nil {
			return nil, fmt.Errorf("f41: init idempotency: %w", err)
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
	encCopy := append([]byte(nil), cfg.EncryptionKey...)
	hmacCopy := append([]byte(nil), cfg.HMACKey...)

	return &Service{
		db:                   cfg.DB,
		guard:                cfg.Guard,
		encKey:               encCopy,
		hmacKey:              hmacCopy,
		idem:                 idem,
		limiter:              limiter,
		client:               client,
		allowLoopbackForTest: cfg.AllowLoopbackForTest,
		now:                  nowFn,
	}, nil
}

func (s *Service) VerifyProfileSignature(prof AmneziaWGProfile) bool {
	digest := computeProfileDigest(prof)
	if subtle.ConstantTimeCompare([]byte(digest), []byte(prof.ProfileDigest)) != 1 {
		return false
	}
	mac := hmac.New(sha256.New, s.hmacKey)
	_, _ = mac.Write([]byte(digest))
	expected := hex.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(expected), []byte(prof.ProfileSignature)) == 1
}

func (s *Service) DecryptPSK(prof AmneziaWGProfile) (string, error) {
	aad := []byte(prof.TenantID + ":" + prof.ID)
	plain, err := crypto.DecryptAESGCM(s.encKey, prof.EncryptedPSK, aad)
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
	case len(parts) == 2 && parts[1] == "tune" && r.Method == http.MethodPost:
		s.handleTune(w, r, p, parts[0])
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
		rec, found, err := s.idem.Lookup(p.TenantID, "f41:create", idemKey, rawBody)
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

	var req createProfileRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	req.ProfileName = strings.TrimSpace(req.ProfileName)
	if req.ProfileName == "" || strings.TrimSpace(req.PreSharedKey) == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "profile_name and pre_shared_key are required")
		return
	}
	if err := validateAmneziaParams(req.Jc, req.Jmin, req.Jmax, req.S1, req.S2, req.H1, req.H2, req.H3, req.H4); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_AMNEZIA_PARAMS", err.Error())
		return
	}
	if strings.TrimSpace(req.TunerProbeURL) != "" {
		if err := validateProbeURL(strings.TrimSpace(req.TunerProbeURL), s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	now := s.now()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("awg-%d-%d", now.Unix(), s.seq.Add(1))
	}
	encPSK, err := crypto.EncryptAESGCM(s.encKey, []byte(req.PreSharedKey), []byte(p.TenantID+":"+id))
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "CRYPTO_ERROR", "failed to encrypt pre-shared key")
		return
	}

	prof := AmneziaWGProfile{
		ID:               id,
		TenantID:         p.TenantID,
		ProfileName:      req.ProfileName,
		Jc:               req.Jc,
		Jmin:             req.Jmin,
		Jmax:             req.Jmax,
		S1:               req.S1,
		S2:               req.S2,
		H1:               req.H1,
		H2:               req.H2,
		H3:               req.H3,
		H4:               req.H4,
		AdaptivePMTU:     computeAdaptivePMTU(req.S1, req.S2),
		EncryptedPSK:     encPSK,
		TunerProbeURL:    strings.TrimSpace(req.TunerProbeURL),
		DPIBypassRateBPS: 9700,
		Version:          1,
		CreatedBy:        p.ActorID,
		UpdatedBy:        p.ActorID,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	s.signProfile(&prof)

	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(profilesBucket)
		if raw := b.Get(key); raw != nil {
			var existing AmneziaWGProfile
			if json.Unmarshal(raw, &existing) == nil && existing.DeletedAt != nil {
				return errTombstoned
			}
			return errors.New("amneziawg profile already exists")
		}
		buf, err := json.Marshal(prof)
		if err != nil {
			return err
		}
		return b.Put(key, buf)
	})
	if err != nil {
		if errors.Is(err, errTombstoned) {
			auth.WriteJSONError(w, http.StatusConflict, "PROFILE_TOMBSTONED", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusConflict, "PROFILE_EXISTS", err.Error())
		return
	}

	respBytes, _ := json.Marshal(prof)
	if idemKey != "" {
		_ = s.idem.Save(p.TenantID, "f41:create", idemKey, rawBody, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) handleList(w http.ResponseWriter, _ *http.Request, p auth.Principal) {
	items := make([]AmneziaWGProfile, 0)
	prefix := p.TenantID + ":"
	_ = s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(profilesBucket)
		return b.ForEach(func(k, v []byte) error {
			if !strings.HasPrefix(string(k), prefix) {
				return nil
			}
			var prof AmneziaWGProfile
			if json.Unmarshal(v, &prof) == nil && prof.DeletedAt == nil {
				items = append(items, prof)
			}
			return nil
		})
	})
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	resp, _ := json.Marshal(map[string]any{"items": items, "count": len(items)})
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handleGet(w http.ResponseWriter, _ *http.Request, p auth.Principal, id string) {
	prof, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	resp, _ := json.Marshal(prof)
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handlePatch(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	rawBody, err := readBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	var req patchProfileRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	if req.Version == nil || *req.Version < 1 {
		auth.WriteJSONError(w, http.StatusBadRequest, "VERSION_REQUIRED", "positive version is required")
		return
	}
	if req.TunerProbeURL != nil && strings.TrimSpace(*req.TunerProbeURL) != "" {
		if err := validateProbeURL(strings.TrimSpace(*req.TunerProbeURL), s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	var updated AmneziaWGProfile
	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(profilesBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur AmneziaWGProfile
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		if cur.Version != *req.Version {
			return errVersionConflict
		}
		if req.Jc != nil {
			cur.Jc = *req.Jc
		}
		if req.Jmin != nil {
			cur.Jmin = *req.Jmin
		}
		if req.Jmax != nil {
			cur.Jmax = *req.Jmax
		}
		if req.S1 != nil {
			cur.S1 = *req.S1
		}
		if req.S2 != nil {
			cur.S2 = *req.S2
		}
		if req.TunerProbeURL != nil {
			cur.TunerProbeURL = strings.TrimSpace(*req.TunerProbeURL)
		}
		if err := validateAmneziaParams(cur.Jc, cur.Jmin, cur.Jmax, cur.S1, cur.S2, cur.H1, cur.H2, cur.H3, cur.H4); err != nil {
			return err
		}
		cur.AdaptivePMTU = computeAdaptivePMTU(cur.S1, cur.S2)
		cur.Version++
		cur.UpdatedBy = p.ActorID
		cur.UpdatedAt = s.now()
		s.signProfile(&cur)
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
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_AMNEZIA_PARAMS", err.Error())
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
		b := tx.Bucket(profilesBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur AmneziaWGProfile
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

func (s *Service) handleTune(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	prof, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	degraded := false
	fallbackCode := ""
	probeStatus := 0

	if prof.TunerProbeURL == "" {
		degraded = true
		fallbackCode = ErrCodeProviderUnavailable
	} else {
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, prof.TunerProbeURL, nil)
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
		b := tx.Bucket(profilesBucket)
		raw := b.Get(key)
		if raw == nil {
			return nil
		}
		var cur AmneziaWGProfile
		if json.Unmarshal(raw, &cur) != nil || cur.DeletedAt != nil {
			return nil
		}
		cur.DegradedFallbackUsed = degraded
		cur.LastProbeCode = fallbackCode
		cur.LastProbeAt = &now
		if degraded {
			cur.AdaptivePMTU = 1280
			cur.DPIBypassRateBPS = 9650
		} else {
			cur.DPIBypassRateBPS = 9850
		}
		cur.Version++
		cur.UpdatedAt = now
		cur.UpdatedBy = p.ActorID
		s.signProfile(&cur)
		if buf, mErr := json.Marshal(cur); mErr == nil {
			_ = b.Put(key, buf)
			prof = cur
		}
		return nil
	})

	out, _ := json.Marshal(tuneResponse{
		ProfileID:            prof.ID,
		TenantID:             p.TenantID,
		AdaptivePMTU:         prof.AdaptivePMTU,
		DPIBypassRateBPS:     prof.DPIBypassRateBPS,
		DegradedFallbackUsed: degraded,
		FallbackCode:         fallbackCode,
		ProbeStatus:          probeStatus,
		Profile:              prof,
	})
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Service) loadActive(tenantID, id string) (AmneziaWGProfile, error) {
	var prof AmneziaWGProfile
	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(profilesBucket).Get(compositeKey(tenantID, id))
		if raw == nil {
			return errNotFound
		}
		if err := json.Unmarshal(raw, &prof); err != nil {
			return err
		}
		if prof.DeletedAt != nil {
			return errNotFound
		}
		return nil
	})
	return prof, err
}

func (s *Service) signProfile(prof *AmneziaWGProfile) {
	digest := computeProfileDigest(*prof)
	prof.ProfileDigest = digest
	mac := hmac.New(sha256.New, s.hmacKey)
	_, _ = mac.Write([]byte(digest))
	prof.ProfileSignature = hex.EncodeToString(mac.Sum(nil))
}

func computeProfileDigest(prof AmneziaWGProfile) string {
	canonical := fmt.Sprintf("%s|%s|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d",
		prof.TenantID, prof.ID, prof.Jc, prof.Jmin, prof.Jmax, prof.S1, prof.S2,
		prof.H1, prof.H2, prof.H3, prof.H4, prof.AdaptivePMTU, prof.Version)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

func validateAmneziaParams(jc, jmin, jmax, s1, s2 int, h1, h2, h3, h4 uint32) error {
	if jc < 1 || jc > 128 {
		return errors.New("jc must be between 1 and 128")
	}
	if jmin < 8 || jmax > 1280 || jmin >= jmax {
		return errors.New("jmin/jmax must satisfy 8 <= jmin < jmax <= 1280")
	}
	if s1 < 0 || s1 > 1132 || s2 < 0 || s2 > 1132 || s1+56 == s2 {
		return errors.New("invalid s1/s2 padding sizes (s1+56 must not equal s2)")
	}
	headers := map[uint32]struct{}{h1: {}, h2: {}, h3: {}, h4: {}}
	if len(headers) != 4 || h1 == 0 || h2 == 0 || h3 == 0 || h4 == 0 {
		return errors.New("h1..h4 magic headers must be 4 distinct non-zero values")
	}
	return nil
}

func computeAdaptivePMTU(s1, s2 int) int {
	maxPad := s1
	if s2 > maxPad {
		maxPad = s2
	}
	pmtu := 1420 - (maxPad / 4)
	if pmtu < 1280 {
		return 1280
	}
	return pmtu
}

func compositeKey(tenantID, id string) []byte {
	return []byte(tenantID + ":" + id)
}

func validateProbeURL(raw string, allowLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("tuner_probe_url must be a valid http or https URL")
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
