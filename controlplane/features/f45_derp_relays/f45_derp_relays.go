package f45_derp_relays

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
	FeatureCode                = "R28-F45"
	CloudEventType             = "com.aether.r28.self_hosted_geo_anycast_derp_relays.v1"
	CanonicalRoute             = "/api/v2/vipro_vpn/self-hosted-geo-anycast-derp-relays"
	AliasRoute                 = "/api/v2/infra/derp-relays"
	ProviderCode               = "CORE45"
	ErrCodeProviderUnavailable = "CORE45_PROVIDER_UNAVAILABLE"

	RelayStatusActive   = "active"
	RelayStatusDraining = "draining"
	RelayStatusDegraded = "degraded"

	minPoWDifficulty    = 8
	maxPoWDifficulty    = 28
	maxRequestBodyBytes = 1 << 20
)

var (
	relaysBucket = []byte("f45_derp_relays")
	probesBucket = []byte("f45_derp_probes")
	readRoles    = []string{"admin", "operator", "viewer", "reader"}
	writeRoles   = []string{"admin", "operator"}
)

var (
	errNotFound        = errors.New("derp relay node not found")
	errVersionConflict = errors.New("optimistic locking version conflict")
	errTombstoned      = errors.New("derp relay node is soft-deleted and cannot be resurrected")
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

type DERPRelayNode struct {
	ID                   string     `json:"id"`
	TenantID             string     `json:"tenant_id"`
	RegionCode           string     `json:"region_code"`
	AnycastHostname      string     `json:"anycast_hostname"`
	QUICPort             int        `json:"quic_port"`
	PoWDifficulty        int        `json:"pow_difficulty"`
	P95RTTMS             float64    `json:"p95_rtt_ms"`
	RelayStatus          string     `json:"relay_status"`
	EncryptedAuthSecret  string     `json:"encrypted_auth_secret"`
	RelayMapDigest       string     `json:"relay_map_digest"`
	RelayMapSignature    string     `json:"relay_map_signature"`
	HealthProbeURL       string     `json:"health_probe_url,omitempty"`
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

type derpProbeRecord struct {
	ID                   string     `json:"id"`
	TenantID             string     `json:"tenant_id"`
	RelayID              string     `json:"relay_id"`
	ProbeURL             string     `json:"probe_url,omitempty"`
	StatusCode           int        `json:"status_code,omitempty"`
	DegradedFallbackUsed bool       `json:"degraded_fallback_used"`
	FallbackCode         string     `json:"fallback_code,omitempty"`
	ProbedBy             string     `json:"probed_by"`
	ProbedAt             time.Time  `json:"probed_at"`
	DeletedAt            *time.Time `json:"deleted_at,omitempty"`
	DeletedBy            string     `json:"deleted_by,omitempty"`
}

type createRelayRequest struct {
	ID              string  `json:"id,omitempty"`
	RegionCode      string  `json:"region_code"`
	AnycastHostname string  `json:"anycast_hostname"`
	QUICPort        int     `json:"quic_port"`
	PoWDifficulty   int     `json:"pow_difficulty"`
	P95RTTMS        float64 `json:"p95_rtt_ms"`
	RelayStatus     string  `json:"relay_status,omitempty"`
	RelayAuthSecret string  `json:"relay_auth_secret"`
	HealthProbeURL  string  `json:"health_probe_url,omitempty"`
}

type patchRelayRequest struct {
	Version         *int     `json:"version"`
	RegionCode      *string  `json:"region_code,omitempty"`
	AnycastHostname *string  `json:"anycast_hostname,omitempty"`
	QUICPort        *int     `json:"quic_port,omitempty"`
	PoWDifficulty   *int     `json:"pow_difficulty,omitempty"`
	P95RTTMS        *float64 `json:"p95_rtt_ms,omitempty"`
	RelayStatus     *string  `json:"relay_status,omitempty"`
	HealthProbeURL  *string  `json:"health_probe_url,omitempty"`
}

type probeResponse struct {
	RelayID              string        `json:"relay_id"`
	TenantID             string        `json:"tenant_id"`
	ProbeID              string        `json:"probe_id"`
	RelayStatus          string        `json:"relay_status"`
	DegradedFallbackUsed bool          `json:"degraded_fallback_used"`
	FallbackCode         string        `json:"fallback_code,omitempty"`
	ProbeStatus          int           `json:"probe_status,omitempty"`
	Relay                DERPRelayNode `json:"relay"`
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
		if _, err := tx.CreateBucketIfNotExists(relaysBucket); err != nil {
			return err
		}
		_, err := tx.CreateBucketIfNotExists(probesBucket)
		return err
	}); err != nil {
		return nil, fmt.Errorf("f45: init buckets: %w", err)
	}

	idem := cfg.Idempotency
	if idem == nil {
		var err error
		idem, err = idempotency.NewStore(cfg.DB)
		if err != nil {
			return nil, fmt.Errorf("f45: init idempotency: %w", err)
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

func (s *Service) VerifyRelayMapSignature(node DERPRelayNode) bool {
	digest := computeRelayMapDigest(node)
	if subtle.ConstantTimeCompare([]byte(digest), []byte(node.RelayMapDigest)) != 1 {
		return false
	}
	mac := hmac.New(sha256.New, s.hmacKey)
	_, _ = mac.Write([]byte(digest))
	expected := hex.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(expected), []byte(node.RelayMapSignature)) == 1
}

func (s *Service) DecryptAuthSecret(node DERPRelayNode) (string, error) {
	aad := []byte(node.TenantID + ":" + node.ID)
	plain, err := crypto.DecryptAESGCM(s.encKey, node.EncryptedAuthSecret, aad)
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
		rec, found, err := s.idem.Lookup(p.TenantID, "f45:create", idemKey, rawBody)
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

	var req createRelayRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	req.RegionCode = strings.TrimSpace(req.RegionCode)
	req.AnycastHostname = strings.TrimSpace(req.AnycastHostname)
	req.RelayStatus = strings.ToLower(strings.TrimSpace(req.RelayStatus))
	if req.RelayStatus == "" {
		req.RelayStatus = RelayStatusActive
	}
	if req.RegionCode == "" || req.AnycastHostname == "" || strings.TrimSpace(req.RelayAuthSecret) == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "region_code, anycast_hostname, and relay_auth_secret are required")
		return
	}
	if err := validateRelayParams(req.QUICPort, req.PoWDifficulty, req.P95RTTMS, req.RelayStatus); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_DERP_PARAMS", err.Error())
		return
	}
	probeURL := strings.TrimSpace(req.HealthProbeURL)
	if probeURL != "" {
		if err := validateProbeURL(probeURL, s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	now := s.now()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("derp-%d-%d", now.Unix(), s.seq.Add(1))
	}
	encSecret, err := crypto.EncryptAESGCM(s.encKey, []byte(req.RelayAuthSecret), []byte(p.TenantID+":"+id))
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "CRYPTO_ERROR", "failed to encrypt relay auth secret")
		return
	}

	node := DERPRelayNode{
		ID:                  id,
		TenantID:            p.TenantID,
		RegionCode:          req.RegionCode,
		AnycastHostname:     req.AnycastHostname,
		QUICPort:            req.QUICPort,
		PoWDifficulty:       req.PoWDifficulty,
		P95RTTMS:            req.P95RTTMS,
		RelayStatus:         req.RelayStatus,
		EncryptedAuthSecret: encSecret,
		HealthProbeURL:      probeURL,
		Version:             1,
		CreatedBy:           p.ActorID,
		UpdatedBy:           p.ActorID,
		CreatedAt:           now,
		UpdatedAt:           now,
	}
	s.signRelay(&node)

	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(relaysBucket)
		if raw := b.Get(key); raw != nil {
			var existing DERPRelayNode
			if json.Unmarshal(raw, &existing) == nil && existing.DeletedAt != nil {
				return errTombstoned
			}
			return errors.New("derp relay node already exists")
		}
		buf, err := json.Marshal(node)
		if err != nil {
			return err
		}
		return b.Put(key, buf)
	})
	if err != nil {
		if errors.Is(err, errTombstoned) {
			auth.WriteJSONError(w, http.StatusConflict, "RELAY_TOMBSTONED", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusConflict, "RELAY_EXISTS", err.Error())
		return
	}

	respBytes, _ := json.Marshal(node)
	if idemKey != "" {
		_ = s.idem.Save(p.TenantID, "f45:create", idemKey, rawBody, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) handleList(w http.ResponseWriter, _ *http.Request, p auth.Principal) {
	items := make([]DERPRelayNode, 0)
	prefix := p.TenantID + ":"
	_ = s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(relaysBucket)
		return b.ForEach(func(k, v []byte) error {
			if !strings.HasPrefix(string(k), prefix) {
				return nil
			}
			var node DERPRelayNode
			if json.Unmarshal(v, &node) == nil && node.DeletedAt == nil {
				items = append(items, node)
			}
			return nil
		})
	})
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	resp, _ := json.Marshal(map[string]any{"items": items, "count": len(items)})
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handleGet(w http.ResponseWriter, _ *http.Request, p auth.Principal, id string) {
	node, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	resp, _ := json.Marshal(node)
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handlePatch(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	rawBody, err := readBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	var req patchRelayRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	if req.Version == nil || *req.Version < 1 {
		auth.WriteJSONError(w, http.StatusBadRequest, "VERSION_REQUIRED", "positive version is required")
		return
	}
	if req.HealthProbeURL != nil && strings.TrimSpace(*req.HealthProbeURL) != "" {
		if err := validateProbeURL(strings.TrimSpace(*req.HealthProbeURL), s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	var updated DERPRelayNode
	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(relaysBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur DERPRelayNode
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		if cur.Version != *req.Version {
			return errVersionConflict
		}
		if req.RegionCode != nil {
			v := strings.TrimSpace(*req.RegionCode)
			if v == "" {
				return errors.New("region_code cannot be empty")
			}
			cur.RegionCode = v
		}
		if req.AnycastHostname != nil {
			v := strings.TrimSpace(*req.AnycastHostname)
			if v == "" {
				return errors.New("anycast_hostname cannot be empty")
			}
			cur.AnycastHostname = v
		}
		if req.QUICPort != nil {
			cur.QUICPort = *req.QUICPort
		}
		if req.PoWDifficulty != nil {
			cur.PoWDifficulty = *req.PoWDifficulty
		}
		if req.P95RTTMS != nil {
			cur.P95RTTMS = *req.P95RTTMS
		}
		if req.RelayStatus != nil {
			cur.RelayStatus = strings.ToLower(strings.TrimSpace(*req.RelayStatus))
		}
		if req.HealthProbeURL != nil {
			cur.HealthProbeURL = strings.TrimSpace(*req.HealthProbeURL)
		}
		if err := validateRelayParams(cur.QUICPort, cur.PoWDifficulty, cur.P95RTTMS, cur.RelayStatus); err != nil {
			return err
		}
		cur.Version++
		cur.UpdatedBy = p.ActorID
		cur.UpdatedAt = s.now()
		s.signRelay(&cur)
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
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_DERP_PARAMS", err.Error())
		}
		return
	}
	resp, _ := json.Marshal(updated)
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handleDelete(w http.ResponseWriter, _ *http.Request, p auth.Principal, id string) {
	key := compositeKey(p.TenantID, id)
	probePrefix := p.TenantID + ":" + id + ":"
	var version int
	err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(relaysBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur DERPRelayNode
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
		if err := b.Put(key, buf); err != nil {
			return err
		}

		// Cascade soft-delete to associated probe records.
		pb := tx.Bucket(probesBucket)
		return pb.ForEach(func(k, v []byte) error {
			if !strings.HasPrefix(string(k), probePrefix) {
				return nil
			}
			var rec derpProbeRecord
			if json.Unmarshal(v, &rec) == nil && rec.DeletedAt == nil {
				rec.DeletedAt = &now
				rec.DeletedBy = p.ActorID
				if pbuf, mErr := json.Marshal(rec); mErr == nil {
					kCopy := append([]byte(nil), k...)
					return pb.Put(kCopy, pbuf)
				}
			}
			return nil
		})
	})
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	resp, _ := json.Marshal(map[string]any{"id": id, "deleted": true, "version": version})
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handleProbe(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	node, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}

	degraded := false
	fallbackCode := ""
	probeStatus := 0
	targetURL := ""

	if node.HealthProbeURL == "" {
		degraded = true
		fallbackCode = ErrCodeProviderUnavailable
	} else {
		targetURL = ensureHealthzURL(node.HealthProbeURL)
		if err := validateProbeURL(targetURL, s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, targetURL, nil)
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
	probeID := fmt.Sprintf("probe-%d-%d", now.Unix(), s.seq.Add(1))
	key := compositeKey(p.TenantID, id)
	probeKey := []byte(p.TenantID + ":" + id + ":" + probeID)

	_ = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(relaysBucket)
		raw := b.Get(key)
		if raw == nil {
			return nil
		}
		var cur DERPRelayNode
		if json.Unmarshal(raw, &cur) != nil || cur.DeletedAt != nil {
			return nil
		}
		cur.DegradedFallbackUsed = degraded
		cur.LastProbeCode = fallbackCode
		cur.LastProbeAt = &now
		if degraded {
			cur.RelayStatus = RelayStatusDegraded
		} else if cur.RelayStatus == RelayStatusDegraded {
			cur.RelayStatus = RelayStatusActive
		}
		cur.Version++
		cur.UpdatedAt = now
		cur.UpdatedBy = p.ActorID
		s.signRelay(&cur)
		if buf, mErr := json.Marshal(cur); mErr == nil {
			_ = b.Put(key, buf)
			node = cur
		}

		rec := derpProbeRecord{
			ID:                   probeID,
			TenantID:             p.TenantID,
			RelayID:              id,
			ProbeURL:             targetURL,
			StatusCode:           probeStatus,
			DegradedFallbackUsed: degraded,
			FallbackCode:         fallbackCode,
			ProbedBy:             p.ActorID,
			ProbedAt:             now,
		}
		if pbuf, mErr := json.Marshal(rec); mErr == nil {
			_ = tx.Bucket(probesBucket).Put(probeKey, pbuf)
		}
		return nil
	})

	out, _ := json.Marshal(probeResponse{
		RelayID:              node.ID,
		TenantID:             p.TenantID,
		ProbeID:              probeID,
		RelayStatus:          node.RelayStatus,
		DegradedFallbackUsed: degraded,
		FallbackCode:         fallbackCode,
		ProbeStatus:          probeStatus,
		Relay:                node,
	})
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Service) loadActive(tenantID, id string) (DERPRelayNode, error) {
	var node DERPRelayNode
	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(relaysBucket).Get(compositeKey(tenantID, id))
		if raw == nil {
			return errNotFound
		}
		if err := json.Unmarshal(raw, &node); err != nil {
			return err
		}
		if node.DeletedAt != nil {
			return errNotFound
		}
		return nil
	})
	return node, err
}

func (s *Service) signRelay(node *DERPRelayNode) {
	digest := computeRelayMapDigest(*node)
	node.RelayMapDigest = digest
	mac := hmac.New(sha256.New, s.hmacKey)
	_, _ = mac.Write([]byte(digest))
	node.RelayMapSignature = hex.EncodeToString(mac.Sum(nil))
}

func computeRelayMapDigest(node DERPRelayNode) string {
	canonical := fmt.Sprintf("%s|%s|%s|%s|%d|%d|%.2f|%s|%d",
		node.TenantID, node.ID, node.RegionCode, node.AnycastHostname,
		node.QUICPort, node.PoWDifficulty, node.P95RTTMS, node.RelayStatus, node.Version)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

func validateRelayParams(quicPort, powDifficulty int, p95RTTMS float64, status string) error {
	if quicPort < 1 || quicPort > 65535 {
		return errors.New("quic_port must be between 1 and 65535")
	}
	if powDifficulty < minPoWDifficulty || powDifficulty > maxPoWDifficulty {
		return errors.New("pow_difficulty must be between 8 and 28")
	}
	if p95RTTMS < 0 {
		return errors.New("p95_rtt_ms must be non-negative")
	}
	switch status {
	case RelayStatusActive, RelayStatusDraining, RelayStatusDegraded:
		return nil
	default:
		return errors.New("relay_status must be one of active, draining, degraded")
	}
}

func ensureHealthzURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	if strings.HasSuffix(u.Path, "/healthz") {
		return u.String()
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/healthz"
	return u.String()
}

func compositeKey(tenantID, id string) []byte {
	return []byte(tenantID + ":" + id)
}

func validateProbeURL(raw string, allowLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("health_probe_url must be a valid http or https URL")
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
