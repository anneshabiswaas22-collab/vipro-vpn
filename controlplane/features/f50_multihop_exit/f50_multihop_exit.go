package f50_multihop_exit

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
	FeatureCode                = "R28-F50"
	CloudEventType             = "com.aether.r28.multi_hop_privacy_exit_orchestrator.v1"
	CanonicalRoute             = "/api/v2/vipro_vpn/multi-hop-privacy-exit-orchestrator"
	AliasRoute                 = "/api/v2/privacy/multihop-exit"
	ProviderCode               = "CORE50"
	ErrCodeProviderUnavailable = "CORE50_PROVIDER_UNAVAILABLE"

	ProtocolWireGuard = "wireguard"
	ProtocolAmneziaWG = "amneziawg"

	ChainStateActive            = "active"
	ChainStateFailoverSingleHop = "failover_single_hop"
	ChainStateDraining          = "draining"

	maxRequestBodyBytes = 1 << 20
	maxOverheadMS       = 5000
)

var (
	chainsBucket = []byte("f50_multihop_chains")
	readRoles    = []string{"admin", "operator", "viewer", "reader"}
	writeRoles   = []string{"admin", "operator"}
)

var (
	errNotFound        = errors.New("multi-hop exit chain not found")
	errVersionConflict = errors.New("optimistic locking version conflict")
	errTombstoned      = errors.New("multi-hop exit chain is soft-deleted and cannot be resurrected")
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

type MultiHopChain struct {
	ID                    string     `json:"id"`
	TenantID              string     `json:"tenant_id"`
	ChainName             string     `json:"chain_name"`
	EntryCountry          string     `json:"entry_country"`
	ExitCountry           string     `json:"exit_country"`
	Protocol              string     `json:"protocol"`
	RAMOnlyAttested       bool       `json:"ram_only_attested"`
	OverheadMS            int        `json:"overhead_ms"`
	ChainState            string     `json:"chain_state"`
	EncryptedHopTunnelKey string     `json:"encrypted_hop_tunnel_key"`
	ExitProbeURL          string     `json:"exit_probe_url,omitempty"`
	ChainDigest           string     `json:"chain_digest"`
	ChainSignature        string     `json:"chain_signature"`
	DegradedFailoverUsed  bool       `json:"degraded_failover_used"`
	LastProbeCode         string     `json:"last_probe_code,omitempty"`
	LastProbeAt           *time.Time `json:"last_probe_at,omitempty"`
	Version               int        `json:"version"`
	CreatedBy             string     `json:"created_by"`
	UpdatedBy             string     `json:"updated_by"`
	CreatedAt             time.Time  `json:"created_at"`
	UpdatedAt             time.Time  `json:"updated_at"`
	DeletedAt             *time.Time `json:"deleted_at,omitempty"`
	DeletedBy             string     `json:"deleted_by,omitempty"`
}

type createChainRequest struct {
	ID              string `json:"id,omitempty"`
	ChainName       string `json:"chain_name"`
	EntryCountry    string `json:"entry_country"`
	ExitCountry     string `json:"exit_country"`
	Protocol        string `json:"protocol,omitempty"`
	RAMOnlyAttested bool   `json:"ram_only_attested"`
	OverheadMS      int    `json:"overhead_ms"`
	ChainState      string `json:"chain_state,omitempty"`
	HopTunnelKey    string `json:"hop_tunnel_key"`
	ExitProbeURL    string `json:"exit_probe_url,omitempty"`
}

type patchChainRequest struct {
	Version         *int    `json:"version"`
	EntryCountry    *string `json:"entry_country,omitempty"`
	ExitCountry     *string `json:"exit_country,omitempty"`
	Protocol        *string `json:"protocol,omitempty"`
	RAMOnlyAttested *bool   `json:"ram_only_attested,omitempty"`
	OverheadMS      *int    `json:"overhead_ms,omitempty"`
	ChainState      *string `json:"chain_state,omitempty"`
	ExitProbeURL    *string `json:"exit_probe_url,omitempty"`
}

type failoverProbeResponse struct {
	ChainID              string        `json:"chain_id"`
	TenantID             string        `json:"tenant_id"`
	ChainState           string        `json:"chain_state"`
	DegradedFailoverUsed bool          `json:"degraded_failover_used"`
	FallbackCode         string        `json:"fallback_code,omitempty"`
	ProbeStatus          int           `json:"probe_status,omitempty"`
	ProbeLatencyMS       int64         `json:"probe_latency_ms"`
	Chain                MultiHopChain `json:"chain"`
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
		_, err := tx.CreateBucketIfNotExists(chainsBucket)
		return err
	}); err != nil {
		return nil, fmt.Errorf("f50: init bucket: %w", err)
	}
	idem := cfg.Idempotency
	if idem == nil {
		var err error
		idem, err = idempotency.NewStore(cfg.DB)
		if err != nil {
			return nil, fmt.Errorf("f50: init idempotency: %w", err)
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
			ConnectTimeout:       250 * time.Millisecond,
			RequestTimeout:       500 * time.Millisecond,
			MaxRetries:           1,
			FailureLimit:         3,
			Window:               30 * time.Second,
			BaseBackoff:          15 * time.Millisecond,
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

func (s *Service) VerifyChainSignature(ch MultiHopChain) bool {
	digest := computeChainDigest(ch)
	if subtle.ConstantTimeCompare([]byte(digest), []byte(ch.ChainDigest)) != 1 {
		return false
	}
	mac := hmac.New(sha256.New, s.hmacKey)
	_, _ = mac.Write([]byte(digest))
	expected := hex.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(expected), []byte(ch.ChainSignature)) == 1
}

func (s *Service) DecryptHopTunnelKey(ch MultiHopChain) (string, error) {
	plain, err := crypto.DecryptAESGCM(s.encKey, ch.EncryptedHopTunnelKey, []byte(ch.TenantID+":"+ch.ID))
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
	case len(parts) == 2 && parts[1] == "failover" && r.Method == http.MethodPost:
		s.handleFailover(w, r, p, parts[0])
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
		rec, found, err := s.idem.Lookup(p.TenantID, "f50:create", idemKey, rawBody)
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

	var req createChainRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	req.ChainName = strings.TrimSpace(req.ChainName)
	req.EntryCountry = normalizeISOCountry(req.EntryCountry)
	req.ExitCountry = normalizeISOCountry(req.ExitCountry)
	if req.ChainName == "" || strings.TrimSpace(req.HopTunnelKey) == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "chain_name and hop_tunnel_key are required")
		return
	}
	if !isValidISOCountry(req.EntryCountry) || !isValidISOCountry(req.ExitCountry) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_COUNTRY", "entry_country and exit_country must be 2-letter ISO codes")
		return
	}
	if req.EntryCountry == req.ExitCountry {
		auth.WriteJSONError(w, http.StatusBadRequest, "COUNTRY_MUST_DIFFER", "entry_country and exit_country must be distinct")
		return
	}
	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	if proto == "" {
		proto = ProtocolWireGuard
	}
	if !isValidProtocol(proto) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROTOCOL", "protocol must be wireguard or amneziawg")
		return
	}
	state := strings.ToLower(strings.TrimSpace(req.ChainState))
	if state == "" {
		state = ChainStateActive
	}
	if !isValidChainState(state) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_CHAIN_STATE", "chain_state must be active, failover_single_hop, or draining")
		return
	}
	if req.OverheadMS < 0 || req.OverheadMS > maxOverheadMS {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_OVERHEAD", "overhead_ms must be between 0 and 5000")
		return
	}
	probeURL := strings.TrimSpace(req.ExitProbeURL)
	if probeURL != "" {
		if err := validateProbeURL(probeURL, s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	now := s.now()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("mhchain-%d-%d", now.Unix(), s.seq.Add(1))
	}
	encKey, err := crypto.EncryptAESGCM(s.encKey, []byte(req.HopTunnelKey), []byte(p.TenantID+":"+id))
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "CRYPTO_ERROR", "failed to encrypt nested hop tunnel key")
		return
	}

	ch := MultiHopChain{
		ID:                    id,
		TenantID:              p.TenantID,
		ChainName:             req.ChainName,
		EntryCountry:          req.EntryCountry,
		ExitCountry:           req.ExitCountry,
		Protocol:              proto,
		RAMOnlyAttested:       req.RAMOnlyAttested,
		OverheadMS:            req.OverheadMS,
		ChainState:            state,
		EncryptedHopTunnelKey: encKey,
		ExitProbeURL:          probeURL,
		Version:               1,
		CreatedBy:             p.ActorID,
		UpdatedBy:             p.ActorID,
		CreatedAt:             now,
		UpdatedAt:             now,
	}
	s.signChain(&ch)

	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(chainsBucket)
		if raw := b.Get(key); raw != nil {
			var existing MultiHopChain
			if json.Unmarshal(raw, &existing) == nil && existing.DeletedAt != nil {
				return errTombstoned
			}
			return errors.New("multi-hop exit chain already exists")
		}
		buf, err := json.Marshal(ch)
		if err != nil {
			return err
		}
		return b.Put(key, buf)
	})
	if err != nil {
		if errors.Is(err, errTombstoned) {
			auth.WriteJSONError(w, http.StatusConflict, "CHAIN_TOMBSTONED", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusConflict, "CHAIN_EXISTS", err.Error())
		return
	}

	respBytes, _ := json.Marshal(ch)
	if idemKey != "" {
		_ = s.idem.Save(p.TenantID, "f50:create", idemKey, rawBody, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) handleList(w http.ResponseWriter, _ *http.Request, p auth.Principal) {
	items := make([]MultiHopChain, 0)
	prefix := p.TenantID + ":"
	_ = s.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(chainsBucket).ForEach(func(k, v []byte) error {
			if !strings.HasPrefix(string(k), prefix) {
				return nil
			}
			var ch MultiHopChain
			if json.Unmarshal(v, &ch) == nil && ch.DeletedAt == nil {
				items = append(items, ch)
			}
			return nil
		})
	})
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	resp, _ := json.Marshal(map[string]any{"items": items, "count": len(items)})
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handleGet(w http.ResponseWriter, _ *http.Request, p auth.Principal, id string) {
	ch, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	resp, _ := json.Marshal(ch)
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handlePatch(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	rawBody, err := readBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	var req patchChainRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	if req.Version == nil || *req.Version < 1 {
		auth.WriteJSONError(w, http.StatusBadRequest, "VERSION_REQUIRED", "positive version is required")
		return
	}
	if req.EntryCountry != nil {
		norm := normalizeISOCountry(*req.EntryCountry)
		if !isValidISOCountry(norm) {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_COUNTRY", "entry_country must be a 2-letter ISO code")
			return
		}
		req.EntryCountry = &norm
	}
	if req.ExitCountry != nil {
		norm := normalizeISOCountry(*req.ExitCountry)
		if !isValidISOCountry(norm) {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_COUNTRY", "exit_country must be a 2-letter ISO code")
			return
		}
		req.ExitCountry = &norm
	}
	if req.Protocol != nil {
		norm := strings.ToLower(strings.TrimSpace(*req.Protocol))
		if !isValidProtocol(norm) {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROTOCOL", "protocol must be wireguard or amneziawg")
			return
		}
		req.Protocol = &norm
	}
	if req.ChainState != nil {
		norm := strings.ToLower(strings.TrimSpace(*req.ChainState))
		if !isValidChainState(norm) {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_CHAIN_STATE", "chain_state must be active, failover_single_hop, or draining")
			return
		}
		req.ChainState = &norm
	}
	if req.OverheadMS != nil && (*req.OverheadMS < 0 || *req.OverheadMS > maxOverheadMS) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_OVERHEAD", "overhead_ms must be between 0 and 5000")
		return
	}
	if req.ExitProbeURL != nil && strings.TrimSpace(*req.ExitProbeURL) != "" {
		if err := validateProbeURL(strings.TrimSpace(*req.ExitProbeURL), s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	var updated MultiHopChain
	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(chainsBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur MultiHopChain
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		if cur.Version != *req.Version {
			return errVersionConflict
		}
		if req.EntryCountry != nil {
			cur.EntryCountry = *req.EntryCountry
		}
		if req.ExitCountry != nil {
			cur.ExitCountry = *req.ExitCountry
		}
		if cur.EntryCountry == cur.ExitCountry {
			return errors.New("entry_country and exit_country must be distinct")
		}
		if req.Protocol != nil {
			cur.Protocol = *req.Protocol
		}
		if req.RAMOnlyAttested != nil {
			cur.RAMOnlyAttested = *req.RAMOnlyAttested
		}
		if req.OverheadMS != nil {
			cur.OverheadMS = *req.OverheadMS
		}
		if req.ChainState != nil {
			cur.ChainState = *req.ChainState
		}
		if req.ExitProbeURL != nil {
			cur.ExitProbeURL = strings.TrimSpace(*req.ExitProbeURL)
		}
		cur.Version++
		cur.UpdatedBy = p.ActorID
		cur.UpdatedAt = s.now()
		s.signChain(&cur)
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
		if err.Error() == "entry_country and exit_country must be distinct" {
			auth.WriteJSONError(w, http.StatusBadRequest, "COUNTRY_MUST_DIFFER", err.Error())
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
		b := tx.Bucket(chainsBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur MultiHopChain
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		now := s.now()
		cur.DeletedAt = &now
		cur.DeletedBy = p.ActorID
		cur.ChainState = ChainStateDraining
		cur.UpdatedAt = now
		cur.UpdatedBy = p.ActorID
		cur.Version++
		s.signChain(&cur)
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
	resp, _ := json.Marshal(map[string]any{"id": id, "deleted": true, "chain_state": ChainStateDraining, "version": version})
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handleFailover(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	ch, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}

	started := time.Now()
	degraded := false
	fallbackCode := ""
	probeStatus := 0

	if ch.ExitProbeURL == "" {
		degraded = true
		fallbackCode = ErrCodeProviderUnavailable
	} else {
		if err := validateProbeURL(ch.ExitProbeURL, s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, ch.ExitProbeURL, nil)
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
	latencyMS := time.Since(started).Milliseconds()

	now := s.now()
	key := compositeKey(p.TenantID, id)
	_ = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(chainsBucket)
		raw := b.Get(key)
		if raw == nil {
			return nil
		}
		var cur MultiHopChain
		if json.Unmarshal(raw, &cur) != nil || cur.DeletedAt != nil {
			return nil
		}
		cur.DegradedFailoverUsed = degraded
		cur.LastProbeCode = fallbackCode
		cur.LastProbeAt = &now
		if degraded {
			cur.ChainState = ChainStateFailoverSingleHop
		} else {
			cur.ChainState = ChainStateActive
		}
		cur.Version++
		cur.UpdatedAt = now
		cur.UpdatedBy = p.ActorID
		s.signChain(&cur)
		if buf, mErr := json.Marshal(cur); mErr == nil {
			_ = b.Put(key, buf)
			ch = cur
		}
		return nil
	})

	out, _ := json.Marshal(failoverProbeResponse{
		ChainID:              ch.ID,
		TenantID:             p.TenantID,
		ChainState:           ch.ChainState,
		DegradedFailoverUsed: degraded,
		FallbackCode:         fallbackCode,
		ProbeStatus:          probeStatus,
		ProbeLatencyMS:       latencyMS,
		Chain:                ch,
	})
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Service) loadActive(tenantID, id string) (MultiHopChain, error) {
	var ch MultiHopChain
	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(chainsBucket).Get(compositeKey(tenantID, id))
		if raw == nil {
			return errNotFound
		}
		if err := json.Unmarshal(raw, &ch); err != nil {
			return err
		}
		if ch.DeletedAt != nil {
			return errNotFound
		}
		return nil
	})
	return ch, err
}

func (s *Service) signChain(ch *MultiHopChain) {
	digest := computeChainDigest(*ch)
	ch.ChainDigest = digest
	mac := hmac.New(sha256.New, s.hmacKey)
	_, _ = mac.Write([]byte(digest))
	ch.ChainSignature = hex.EncodeToString(mac.Sum(nil))
}

func computeChainDigest(ch MultiHopChain) string {
	canonical := fmt.Sprintf("%s|%s|%s|%s|%s|%t|%d|%s|%d",
		ch.TenantID, ch.ID, ch.EntryCountry, ch.ExitCountry, ch.Protocol, ch.RAMOnlyAttested, ch.OverheadMS, ch.ChainState, ch.Version)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

func compositeKey(tenantID, id string) []byte {
	return []byte(tenantID + ":" + id)
}

func normalizeISOCountry(code string) string {
	return strings.ToUpper(strings.TrimSpace(code))
}

func isValidISOCountry(code string) bool {
	if len(code) != 2 {
		return false
	}
	return code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' && code[1] <= 'Z'
}

func isValidProtocol(proto string) bool {
	return proto == ProtocolWireGuard || proto == ProtocolAmneziaWG
}

func isValidChainState(state string) bool {
	return state == ChainStateActive || state == ChainStateFailoverSingleHop || state == ChainStateDraining
}

func validateProbeURL(raw string, allowLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("exit_probe_url must be a valid http or https URL")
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
