package f47_pq_wg_psk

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
	FeatureCode                = "R28-F47"
	CloudEventType             = "com.aether.r28.post_quantum_hybrid_wireguard_psk.v1"
	CanonicalRoute             = "/api/v2/vipro_vpn/post-quantum-hybrid-wireguard-psk"
	AliasRoute                 = "/api/v2/crypto/pq-wg-psk"
	ProviderCode               = "CORE47"
	ErrCodeProviderUnavailable = "CORE47_PROVIDER_UNAVAILABLE"

	KEMMLKEM768  = "ML-KEM-768"
	KEMRosenpass = "Rosenpass-Classic-McEliece-Kyber"
	minRotation  = 120
	maxBodyBytes = 1 << 20
)

var (
	pskBucket  = []byte("f47_pq_wg_psk")
	readRoles  = []string{"admin", "operator", "viewer", "reader"}
	writeRoles = []string{"admin", "operator"}
)

var (
	errNotFound        = errors.New("pq psk session not found")
	errVersionConflict = errors.New("optimistic locking version conflict")
	errTombstoned      = errors.New("pq psk session is soft-deleted and cannot be resurrected")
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

type PQPSKSession struct {
	ID                   string     `json:"id"`
	TenantID             string     `json:"tenant_id"`
	PeerID               string     `json:"peer_id"`
	KEMAlgorithm         string     `json:"kem_algorithm"`
	RotationIntervalSecs int        `json:"rotation_interval_secs"`
	Epoch                int64      `json:"epoch"`
	EncryptedHybridPSK   string     `json:"encrypted_hybrid_psk"`
	ExchangeProbeURL     string     `json:"exchange_probe_url,omitempty"`
	EpochDigest          string     `json:"epoch_digest"`
	EpochSignature       string     `json:"epoch_signature"`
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

type createSessionRequest struct {
	ID                   string `json:"id,omitempty"`
	PeerID               string `json:"peer_id"`
	KEMAlgorithm         string `json:"kem_algorithm"`
	RotationIntervalSecs int    `json:"rotation_interval_secs"`
	HybridPSK            string `json:"hybrid_psk"`
	ExchangeProbeURL     string `json:"exchange_probe_url,omitempty"`
}

type patchSessionRequest struct {
	Version              *int    `json:"version"`
	RotationIntervalSecs *int    `json:"rotation_interval_secs,omitempty"`
	HybridPSK            *string `json:"hybrid_psk,omitempty"`
	ExchangeProbeURL     *string `json:"exchange_probe_url,omitempty"`
}

type rotateResponse struct {
	SessionID            string       `json:"session_id"`
	TenantID             string       `json:"tenant_id"`
	Epoch                int64        `json:"epoch"`
	DegradedFallbackUsed bool         `json:"degraded_fallback_used"`
	FallbackCode         string       `json:"fallback_code,omitempty"`
	ProbeStatus          int          `json:"probe_status,omitempty"`
	Session              PQPSKSession `json:"session"`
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
		_, err := tx.CreateBucketIfNotExists(pskBucket)
		return err
	}); err != nil {
		return nil, fmt.Errorf("f47: init bucket: %w", err)
	}
	idem := cfg.Idempotency
	if idem == nil {
		var err error
		idem, err = idempotency.NewStore(cfg.DB)
		if err != nil {
			return nil, fmt.Errorf("f47: init idempotency: %w", err)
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

func (s *Service) VerifyEpochSignature(sess PQPSKSession) bool {
	digest := computeEpochDigest(sess)
	if subtle.ConstantTimeCompare([]byte(digest), []byte(sess.EpochDigest)) != 1 {
		return false
	}
	mac := hmac.New(sha256.New, s.hmacKey)
	_, _ = mac.Write([]byte(digest))
	expected := hex.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(expected), []byte(sess.EpochSignature)) == 1
}

func (s *Service) DecryptHybridPSK(sess PQPSKSession) (string, error) {
	plain, err := crypto.DecryptAESGCM(s.encKey, sess.EncryptedHybridPSK, []byte(sess.TenantID+":"+sess.ID))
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
	case len(parts) == 2 && parts[1] == "rotate" && r.Method == http.MethodPost:
		s.handleRotate(w, r, p, parts[0])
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
		rec, found, err := s.idem.Lookup(p.TenantID, "f47:create", idemKey, rawBody)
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

	var req createSessionRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	req.PeerID = strings.TrimSpace(req.PeerID)
	req.KEMAlgorithm = strings.TrimSpace(req.KEMAlgorithm)
	if req.PeerID == "" || strings.TrimSpace(req.HybridPSK) == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "peer_id and hybrid_psk are required")
		return
	}
	if req.KEMAlgorithm != KEMMLKEM768 && req.KEMAlgorithm != KEMRosenpass {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_KEM", "kem_algorithm must be ML-KEM-768 or Rosenpass-Classic-McEliece-Kyber")
		return
	}
	if req.RotationIntervalSecs < minRotation {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_ROTATION", "rotation_interval_secs must be >= 120")
		return
	}
	if strings.TrimSpace(req.ExchangeProbeURL) != "" {
		if err := validateProbeURL(strings.TrimSpace(req.ExchangeProbeURL), s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	now := s.now()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("pqpsk-%d-%d", now.Unix(), s.seq.Add(1))
	}
	encPSK, err := crypto.EncryptAESGCM(s.encKey, []byte(req.HybridPSK), []byte(p.TenantID+":"+id))
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "CRYPTO_ERROR", "failed to encrypt hybrid psk")
		return
	}

	sess := PQPSKSession{
		ID:                   id,
		TenantID:             p.TenantID,
		PeerID:               req.PeerID,
		KEMAlgorithm:         req.KEMAlgorithm,
		RotationIntervalSecs: req.RotationIntervalSecs,
		Epoch:                1,
		EncryptedHybridPSK:   encPSK,
		ExchangeProbeURL:     strings.TrimSpace(req.ExchangeProbeURL),
		Version:              1,
		CreatedBy:            p.ActorID,
		UpdatedBy:            p.ActorID,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	s.signSession(&sess)

	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(pskBucket)
		if raw := b.Get(key); raw != nil {
			var existing PQPSKSession
			if json.Unmarshal(raw, &existing) == nil && existing.DeletedAt != nil {
				return errTombstoned
			}
			return errors.New("pq psk session already exists")
		}
		buf, err := json.Marshal(sess)
		if err != nil {
			return err
		}
		return b.Put(key, buf)
	})
	if err != nil {
		if errors.Is(err, errTombstoned) {
			auth.WriteJSONError(w, http.StatusConflict, "SESSION_TOMBSTONED", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusConflict, "SESSION_EXISTS", err.Error())
		return
	}

	respBytes, _ := json.Marshal(sess)
	if idemKey != "" {
		_ = s.idem.Save(p.TenantID, "f47:create", idemKey, rawBody, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) handleList(w http.ResponseWriter, _ *http.Request, p auth.Principal) {
	items := make([]PQPSKSession, 0)
	prefix := p.TenantID + ":"
	_ = s.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(pskBucket).ForEach(func(k, v []byte) error {
			if !strings.HasPrefix(string(k), prefix) {
				return nil
			}
			var sess PQPSKSession
			if json.Unmarshal(v, &sess) == nil && sess.DeletedAt == nil {
				items = append(items, sess)
			}
			return nil
		})
	})
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	resp, _ := json.Marshal(map[string]any{"items": items, "count": len(items)})
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handleGet(w http.ResponseWriter, _ *http.Request, p auth.Principal, id string) {
	sess, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	resp, _ := json.Marshal(sess)
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handlePatch(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	rawBody, err := readBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	var req patchSessionRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	if req.Version == nil || *req.Version < 1 {
		auth.WriteJSONError(w, http.StatusBadRequest, "VERSION_REQUIRED", "positive version is required")
		return
	}
	if req.RotationIntervalSecs != nil && *req.RotationIntervalSecs < minRotation {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_ROTATION", "rotation_interval_secs must be >= 120")
		return
	}
	if req.ExchangeProbeURL != nil && strings.TrimSpace(*req.ExchangeProbeURL) != "" {
		if err := validateProbeURL(strings.TrimSpace(*req.ExchangeProbeURL), s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	var updated PQPSKSession
	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(pskBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur PQPSKSession
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		if cur.Version != *req.Version {
			return errVersionConflict
		}
		if req.RotationIntervalSecs != nil {
			cur.RotationIntervalSecs = *req.RotationIntervalSecs
		}
		if req.HybridPSK != nil && strings.TrimSpace(*req.HybridPSK) != "" {
			enc, err := crypto.EncryptAESGCM(s.encKey, []byte(*req.HybridPSK), []byte(p.TenantID+":"+id))
			if err != nil {
				return err
			}
			cur.EncryptedHybridPSK = enc
			cur.Epoch++
		}
		if req.ExchangeProbeURL != nil {
			cur.ExchangeProbeURL = strings.TrimSpace(*req.ExchangeProbeURL)
		}
		cur.Version++
		cur.UpdatedBy = p.ActorID
		cur.UpdatedAt = s.now()
		s.signSession(&cur)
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
		b := tx.Bucket(pskBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur PQPSKSession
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

func (s *Service) handleRotate(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	sess, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	degraded := false
	fallbackCode := ""
	probeStatus := 0

	if sess.ExchangeProbeURL == "" {
		degraded = true
		fallbackCode = ErrCodeProviderUnavailable
	} else {
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, sess.ExchangeProbeURL, nil)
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
		b := tx.Bucket(pskBucket)
		raw := b.Get(key)
		if raw == nil {
			return nil
		}
		var cur PQPSKSession
		if json.Unmarshal(raw, &cur) != nil || cur.DeletedAt != nil {
			return nil
		}
		cur.DegradedFallbackUsed = degraded
		cur.LastProbeCode = fallbackCode
		cur.LastProbeAt = &now
		if !degraded {
			cur.Epoch++
		}
		cur.Version++
		cur.UpdatedAt = now
		cur.UpdatedBy = p.ActorID
		s.signSession(&cur)
		if buf, mErr := json.Marshal(cur); mErr == nil {
			_ = b.Put(key, buf)
			sess = cur
		}
		return nil
	})

	out, _ := json.Marshal(rotateResponse{
		SessionID:            sess.ID,
		TenantID:             p.TenantID,
		Epoch:                sess.Epoch,
		DegradedFallbackUsed: degraded,
		FallbackCode:         fallbackCode,
		ProbeStatus:          probeStatus,
		Session:              sess,
	})
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Service) loadActive(tenantID, id string) (PQPSKSession, error) {
	var sess PQPSKSession
	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(pskBucket).Get(compositeKey(tenantID, id))
		if raw == nil {
			return errNotFound
		}
		if err := json.Unmarshal(raw, &sess); err != nil {
			return err
		}
		if sess.DeletedAt != nil {
			return errNotFound
		}
		return nil
	})
	return sess, err
}

func (s *Service) signSession(sess *PQPSKSession) {
	digest := computeEpochDigest(*sess)
	sess.EpochDigest = digest
	mac := hmac.New(sha256.New, s.hmacKey)
	_, _ = mac.Write([]byte(digest))
	sess.EpochSignature = hex.EncodeToString(mac.Sum(nil))
}

func computeEpochDigest(sess PQPSKSession) string {
	canonical := fmt.Sprintf("%s|%s|%s|%s|%d|%d|%d",
		sess.TenantID, sess.ID, sess.PeerID, sess.KEMAlgorithm, sess.RotationIntervalSecs, sess.Epoch, sess.Version)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

func compositeKey(tenantID, id string) []byte {
	return []byte(tenantID + ":" + id)
}

func validateProbeURL(raw string, allowLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("exchange_probe_url must be a valid http or https URL")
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
