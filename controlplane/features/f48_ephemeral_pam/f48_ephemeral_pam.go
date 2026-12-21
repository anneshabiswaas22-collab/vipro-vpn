package f48_ephemeral_pam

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
	FeatureCode                = "R28-F48"
	CloudEventType             = "com.aether.r28.zero_trust_ssh_k8s_ephemeral_pam.v1"
	CanonicalRoute             = "/api/v2/vipro_vpn/zero-trust-ssh-k8s-ephemeral-pam"
	AliasRoute                 = "/api/v2/ztna/ephemeral-pam"
	ProviderCode               = "CORE48"
	ErrCodeProviderUnavailable = "CORE48_PROVIDER_UNAVAILABLE"

	TargetKindSSH = "ssh"
	TargetKindK8s = "k8s"

	RiskStateClean   = "clean"
	RiskStateFlagged = "flagged"
	RiskStateRevoked = "revoked"

	MinTTLSeconds = 60
	MaxTTLSeconds = 3600

	maxRequestBodyBytes = 1 << 20
)

var (
	sessionsBucket = []byte("f48_pam_sessions")
	readRoles      = []string{"admin", "operator", "viewer", "reader"}
	writeRoles     = []string{"admin", "operator"}
)

var (
	errNotFound        = errors.New("ephemeral pam session not found")
	errVersionConflict = errors.New("optimistic locking version conflict")
	errTombstoned      = errors.New("ephemeral pam session is soft-deleted and cannot be resurrected")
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

type EphemeralPAMSession struct {
	ID                   string     `json:"id"`
	TenantID             string     `json:"tenant_id"`
	TargetKind           string     `json:"target_kind"`
	TargetHost           string     `json:"target_host"`
	PrincipalEmail       string     `json:"principal_email"`
	TTLSeconds           int        `json:"ttl_seconds"`
	AsciicastDigest      string     `json:"asciicast_digest,omitempty"`
	RiskState            string     `json:"risk_state"`
	AuditProbeURL        string     `json:"audit_probe_url,omitempty"`
	CertReceiptDigest    string     `json:"cert_receipt_digest"`
	CertReceiptSignature string     `json:"cert_receipt_signature"`
	DegradedFallbackUsed bool       `json:"degraded_fallback_used"`
	LastAuditCode        string     `json:"last_audit_code,omitempty"`
	LastAuditAt          *time.Time `json:"last_audit_at,omitempty"`
	Version              int        `json:"version"`
	CreatedBy            string     `json:"created_by"`
	UpdatedBy            string     `json:"updated_by"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
	DeletedAt            *time.Time `json:"deleted_at,omitempty"`
	DeletedBy            string     `json:"deleted_by,omitempty"`
}

type createSessionRequest struct {
	ID              string `json:"id,omitempty"`
	TargetKind      string `json:"target_kind"`
	TargetHost      string `json:"target_host"`
	PrincipalEmail  string `json:"principal_email"`
	TTLSeconds      int    `json:"ttl_seconds"`
	AsciicastDigest string `json:"asciicast_digest,omitempty"`
	AuditProbeURL   string `json:"audit_probe_url,omitempty"`
}

type patchSessionRequest struct {
	Version         *int    `json:"version"`
	TTLSeconds      *int    `json:"ttl_seconds,omitempty"`
	AsciicastDigest *string `json:"asciicast_digest,omitempty"`
	RiskState       *string `json:"risk_state,omitempty"`
	AuditProbeURL   *string `json:"audit_probe_url,omitempty"`
}

type auditProbeResponse struct {
	SessionID            string              `json:"session_id"`
	TenantID             string              `json:"tenant_id"`
	RiskState            string              `json:"risk_state"`
	DegradedFallbackUsed bool                `json:"degraded_fallback_used"`
	FallbackCode         string              `json:"fallback_code,omitempty"`
	ProbeStatus          int                 `json:"probe_status,omitempty"`
	Session              EphemeralPAMSession `json:"session"`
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
			return nil, fmt.Errorf("f48: generate ed25519 key: %w", err)
		}
	} else {
		if len(priv) != ed25519.PrivateKeySize {
			return nil, errors.New("signing private key must be 64-byte Ed25519 key")
		}
		pub = priv.Public().(ed25519.PublicKey)
	}

	if err := cfg.DB.Update(func(tx *bbolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(sessionsBucket)
		return err
	}); err != nil {
		return nil, fmt.Errorf("f48: init bucket: %w", err)
	}

	idem := cfg.Idempotency
	if idem == nil {
		var err error
		idem, err = idempotency.NewStore(cfg.DB)
		if err != nil {
			return nil, fmt.Errorf("f48: init idempotency: %w", err)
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

func (s *Service) VerifyCertReceipt(sess EphemeralPAMSession) bool {
	digest := computeCertReceiptDigest(sess)
	if digest != sess.CertReceiptDigest {
		return false
	}
	return crypto.VerifyEd25519(s.pubKey, []byte(digest), sess.CertReceiptSignature)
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
	case len(parts) == 2 && parts[1] == "audit" && r.Method == http.MethodPost:
		s.handleAudit(w, r, p, parts[0])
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
		rec, found, err := s.idem.Lookup(p.TenantID, "f48:create", idemKey, rawBody)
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
	req.TargetKind = strings.ToLower(strings.TrimSpace(req.TargetKind))
	req.TargetHost = strings.TrimSpace(req.TargetHost)
	req.PrincipalEmail = strings.TrimSpace(req.PrincipalEmail)
	req.AsciicastDigest = strings.TrimSpace(req.AsciicastDigest)
	req.AuditProbeURL = strings.TrimSpace(req.AuditProbeURL)

	if req.TargetKind != TargetKindSSH && req.TargetKind != TargetKindK8s {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_TARGET_KIND", "target_kind must be ssh or k8s")
		return
	}
	if req.TargetHost == "" || req.PrincipalEmail == "" || !strings.Contains(req.PrincipalEmail, "@") {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_TARGET", "target_host and valid principal_email are required")
		return
	}
	if req.TTLSeconds < MinTTLSeconds || req.TTLSeconds > MaxTTLSeconds {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_TTL", "ttl_seconds must be between 60 and 3600")
		return
	}
	if req.AuditProbeURL != "" {
		if err := validateProbeURL(req.AuditProbeURL, s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	now := s.now()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("pam-%d-%d", now.Unix(), s.seq.Add(1))
	}
	sess := EphemeralPAMSession{
		ID:              id,
		TenantID:        p.TenantID,
		TargetKind:      req.TargetKind,
		TargetHost:      req.TargetHost,
		PrincipalEmail:  req.PrincipalEmail,
		TTLSeconds:      req.TTLSeconds,
		AsciicastDigest: req.AsciicastDigest,
		RiskState:       RiskStateClean,
		AuditProbeURL:   req.AuditProbeURL,
		Version:         1,
		CreatedBy:       p.ActorID,
		UpdatedBy:       p.ActorID,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	s.signSession(&sess)

	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(sessionsBucket)
		if raw := b.Get(key); raw != nil {
			var existing EphemeralPAMSession
			if json.Unmarshal(raw, &existing) == nil && existing.DeletedAt != nil {
				return errTombstoned
			}
			return errors.New("ephemeral pam session already exists")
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
		_ = s.idem.Save(p.TenantID, "f48:create", idemKey, rawBody, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) handleList(w http.ResponseWriter, _ *http.Request, p auth.Principal) {
	items := make([]EphemeralPAMSession, 0)
	prefix := p.TenantID + ":"
	_ = s.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(sessionsBucket).ForEach(func(k, v []byte) error {
			if !strings.HasPrefix(string(k), prefix) {
				return nil
			}
			var sess EphemeralPAMSession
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
	if req.TTLSeconds != nil && (*req.TTLSeconds < MinTTLSeconds || *req.TTLSeconds > MaxTTLSeconds) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_TTL", "ttl_seconds must be between 60 and 3600")
		return
	}
	if req.RiskState != nil {
		st := *req.RiskState
		if st != RiskStateClean && st != RiskStateFlagged && st != RiskStateRevoked {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_RISK_STATE", "risk_state must be clean, flagged, or revoked")
			return
		}
	}
	if req.AuditProbeURL != nil && strings.TrimSpace(*req.AuditProbeURL) != "" {
		if err := validateProbeURL(strings.TrimSpace(*req.AuditProbeURL), s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	var updated EphemeralPAMSession
	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(sessionsBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur EphemeralPAMSession
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		if cur.Version != *req.Version {
			return errVersionConflict
		}
		if req.TTLSeconds != nil {
			cur.TTLSeconds = *req.TTLSeconds
		}
		if req.AsciicastDigest != nil {
			cur.AsciicastDigest = strings.TrimSpace(*req.AsciicastDigest)
		}
		if req.RiskState != nil {
			cur.RiskState = *req.RiskState
		}
		if req.AuditProbeURL != nil {
			cur.AuditProbeURL = strings.TrimSpace(*req.AuditProbeURL)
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
		switch {
		case errors.Is(err, errNotFound):
			auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		case errors.Is(err, errVersionConflict):
			auth.WriteJSONError(w, http.StatusConflict, "VERSION_CONFLICT", err.Error())
		default:
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_UPDATE", err.Error())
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
		b := tx.Bucket(sessionsBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur EphemeralPAMSession
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		now := s.now()
		cur.DeletedAt = &now
		cur.DeletedBy = p.ActorID
		cur.RiskState = RiskStateRevoked
		cur.UpdatedAt = now
		cur.UpdatedBy = p.ActorID
		cur.Version++
		version = cur.Version
		s.signSession(&cur)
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

func (s *Service) handleAudit(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	sess, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	degraded := false
	fallbackCode := ""
	probeStatus := 0

	if sess.AuditProbeURL == "" {
		degraded = true
		fallbackCode = ErrCodeProviderUnavailable
	} else {
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, sess.AuditProbeURL, nil)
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
		b := tx.Bucket(sessionsBucket)
		raw := b.Get(key)
		if raw == nil {
			return nil
		}
		var cur EphemeralPAMSession
		if json.Unmarshal(raw, &cur) != nil || cur.DeletedAt != nil {
			return nil
		}
		cur.DegradedFallbackUsed = degraded
		cur.LastAuditCode = fallbackCode
		cur.LastAuditAt = &now
		if degraded {
			cur.RiskState = RiskStateFlagged
		} else if cur.RiskState != RiskStateRevoked {
			cur.RiskState = RiskStateClean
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

	out, _ := json.Marshal(auditProbeResponse{
		SessionID:            sess.ID,
		TenantID:             p.TenantID,
		RiskState:            sess.RiskState,
		DegradedFallbackUsed: degraded,
		FallbackCode:         fallbackCode,
		ProbeStatus:          probeStatus,
		Session:              sess,
	})
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Service) loadActive(tenantID, id string) (EphemeralPAMSession, error) {
	var sess EphemeralPAMSession
	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(sessionsBucket).Get(compositeKey(tenantID, id))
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

func (s *Service) signSession(sess *EphemeralPAMSession) {
	digest := computeCertReceiptDigest(*sess)
	sess.CertReceiptDigest = digest
	sess.CertReceiptSignature = crypto.SignEd25519(s.privKey, []byte(digest))
}

func computeCertReceiptDigest(sess EphemeralPAMSession) string {
	canonical := fmt.Sprintf("%s|%s|%s|%s|%s|%d|%s|%s|%d",
		sess.TenantID, sess.ID, sess.TargetKind, sess.TargetHost, sess.PrincipalEmail,
		sess.TTLSeconds, sess.AsciicastDigest, sess.RiskState, sess.Version)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

func compositeKey(tenantID, id string) []byte {
	return []byte(tenantID + ":" + id)
}

func validateProbeURL(raw string, allowLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("audit_probe_url must be a valid http or https URL")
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
