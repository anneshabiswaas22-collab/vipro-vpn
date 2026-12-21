package f53_kill_switch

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
	FeatureCode                = "R28-F53"
	CloudEventType             = "com.aether.r28.kernel_level_kill_switch_leak_audit.v1"
	CanonicalRoute             = "/api/v2/vipro_vpn/kernel-level-kill-switch-leak-audit"
	AliasRoute                 = "/api/v2/security/kill-switch-audit"
	ProviderCode               = "CORE53"
	ErrCodeProviderUnavailable = "CORE53_PROVIDER_UNAVAILABLE"

	BackendNftables = "nftables"
	BackendPF       = "pf"
	BackendWFP      = "wfp"

	AuditStateSealed       = "sealed"
	AuditStateLeakDetected = "leak_detected"
	AuditStateDegraded     = "degraded"

	maxRequestBodyBytes = 1 << 20
)

var (
	policiesBucket = []byte("f53_kill_switch_policies")
	readRoles      = []string{"admin", "operator", "viewer", "reader"}
	writeRoles     = []string{"admin", "operator"}
)

var (
	errNotFound        = errors.New("kill switch policy not found")
	errVersionConflict = errors.New("optimistic locking version conflict")
	errTombstoned      = errors.New("kill switch policy is soft-deleted and cannot be resurrected")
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

type KillSwitchPolicy struct {
	ID                   string     `json:"id"`
	TenantID             string     `json:"tenant_id"`
	DeviceID             string     `json:"device_id"`
	FirewallBackend      string     `json:"firewall_backend"`
	BlockIPv6Leaks       bool       `json:"block_ipv6_leaks"`
	BlockDNSLeaks        bool       `json:"block_dns_leaks"`
	LANBypassEnabled     bool       `json:"lan_bypass_enabled"`
	AuditState           string     `json:"audit_state"`
	LeakProbeURL         string     `json:"leak_probe_url,omitempty"`
	AttestationDigest    string     `json:"attestation_digest"`
	AttestationSignature string     `json:"attestation_signature"`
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

type createPolicyRequest struct {
	ID               string `json:"id,omitempty"`
	DeviceID         string `json:"device_id"`
	FirewallBackend  string `json:"firewall_backend"`
	BlockIPv6Leaks   bool   `json:"block_ipv6_leaks"`
	BlockDNSLeaks    bool   `json:"block_dns_leaks"`
	LANBypassEnabled bool   `json:"lan_bypass_enabled"`
	LeakProbeURL     string `json:"leak_probe_url,omitempty"`
}

type patchPolicyRequest struct {
	Version          *int    `json:"version"`
	FirewallBackend  *string `json:"firewall_backend,omitempty"`
	BlockIPv6Leaks   *bool   `json:"block_ipv6_leaks,omitempty"`
	BlockDNSLeaks    *bool   `json:"block_dns_leaks,omitempty"`
	LANBypassEnabled *bool   `json:"lan_bypass_enabled,omitempty"`
	AuditState       *string `json:"audit_state,omitempty"`
	LeakProbeURL     *string `json:"leak_probe_url,omitempty"`
}

type leakAuditRequest struct {
	LeakProbeURL string `json:"leak_probe_url,omitempty"`
}

type leakAuditResponse struct {
	PolicyID             string           `json:"policy_id"`
	TenantID             string           `json:"tenant_id"`
	DeviceID             string           `json:"device_id"`
	AuditState           string           `json:"audit_state"`
	DegradedFallbackUsed bool             `json:"degraded_fallback_used"`
	FallbackCode         string           `json:"fallback_code,omitempty"`
	ProbeStatus          int              `json:"probe_status,omitempty"`
	Policy               KillSwitchPolicy `json:"policy"`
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
			return nil, fmt.Errorf("f53: generate ed25519 key: %w", err)
		}
	} else {
		if len(priv) != ed25519.PrivateKeySize {
			return nil, errors.New("signing private key must be 64-byte Ed25519 key")
		}
		pub = priv.Public().(ed25519.PublicKey)
	}

	if err := cfg.DB.Update(func(tx *bbolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(policiesBucket)
		return err
	}); err != nil {
		return nil, fmt.Errorf("f53: init bucket: %w", err)
	}

	idem := cfg.Idempotency
	if idem == nil {
		var err error
		idem, err = idempotency.NewStore(cfg.DB)
		if err != nil {
			return nil, fmt.Errorf("f53: init idempotency: %w", err)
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

func (s *Service) VerifyAttestationSignature(p KillSwitchPolicy) bool {
	digest := computeAttestationDigest(p)
	if digest != p.AttestationDigest {
		return false
	}
	return crypto.VerifyEd25519(s.pubKey, []byte(digest), p.AttestationSignature)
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
		rec, found, err := s.idem.Lookup(p.TenantID, "f53:create", idemKey, rawBody)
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

	var req createPolicyRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	req.DeviceID = strings.TrimSpace(req.DeviceID)
	req.FirewallBackend = strings.TrimSpace(req.FirewallBackend)
	req.LeakProbeURL = strings.TrimSpace(req.LeakProbeURL)
	if req.DeviceID == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_DEVICE", "device_id is required")
		return
	}
	if !isValidFirewallBackend(req.FirewallBackend) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BACKEND", "firewall_backend must be one of nftables, pf, or wfp")
		return
	}
	if req.LeakProbeURL != "" {
		if err := validateProbeURL(req.LeakProbeURL, s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	auditState := AuditStateSealed
	if !req.BlockIPv6Leaks || !req.BlockDNSLeaks {
		auditState = AuditStateLeakDetected
	}

	now := s.now()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("ks-%d-%d", now.Unix(), s.seq.Add(1))
	}
	policy := KillSwitchPolicy{
		ID:               id,
		TenantID:         p.TenantID,
		DeviceID:         req.DeviceID,
		FirewallBackend:  req.FirewallBackend,
		BlockIPv6Leaks:   req.BlockIPv6Leaks,
		BlockDNSLeaks:    req.BlockDNSLeaks,
		LANBypassEnabled: req.LANBypassEnabled,
		AuditState:       auditState,
		LeakProbeURL:     req.LeakProbeURL,
		Version:          1,
		CreatedBy:        p.ActorID,
		UpdatedBy:        p.ActorID,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	s.signPolicy(&policy)

	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(policiesBucket)
		if raw := b.Get(key); raw != nil {
			var existing KillSwitchPolicy
			if json.Unmarshal(raw, &existing) == nil && existing.DeletedAt != nil {
				return errTombstoned
			}
			return errors.New("kill switch policy already exists")
		}
		buf, err := json.Marshal(policy)
		if err != nil {
			return err
		}
		return b.Put(key, buf)
	})
	if err != nil {
		if errors.Is(err, errTombstoned) {
			auth.WriteJSONError(w, http.StatusConflict, "POLICY_TOMBSTONED", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusConflict, "POLICY_EXISTS", err.Error())
		return
	}

	respBytes, _ := json.Marshal(policy)
	if idemKey != "" {
		_ = s.idem.Save(p.TenantID, "f53:create", idemKey, rawBody, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) handleList(w http.ResponseWriter, _ *http.Request, p auth.Principal) {
	items := make([]KillSwitchPolicy, 0)
	prefix := p.TenantID + ":"
	_ = s.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(policiesBucket).ForEach(func(k, v []byte) error {
			if !strings.HasPrefix(string(k), prefix) {
				return nil
			}
			var pol KillSwitchPolicy
			if json.Unmarshal(v, &pol) == nil && pol.DeletedAt == nil {
				items = append(items, pol)
			}
			return nil
		})
	})
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	resp, _ := json.Marshal(map[string]any{"items": items, "count": len(items)})
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handleGet(w http.ResponseWriter, _ *http.Request, p auth.Principal, id string) {
	pol, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	resp, _ := json.Marshal(pol)
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handlePatch(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	rawBody, err := readBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	var req patchPolicyRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	if req.Version == nil || *req.Version < 1 {
		auth.WriteJSONError(w, http.StatusBadRequest, "VERSION_REQUIRED", "positive version is required")
		return
	}
	if req.FirewallBackend != nil {
		be := strings.TrimSpace(*req.FirewallBackend)
		if !isValidFirewallBackend(be) {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BACKEND", "firewall_backend must be one of nftables, pf, or wfp")
			return
		}
	}
	if req.AuditState != nil {
		st := *req.AuditState
		if !isValidAuditState(st) {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_AUDIT_STATE", "invalid audit_state")
			return
		}
	}
	if req.LeakProbeURL != nil && strings.TrimSpace(*req.LeakProbeURL) != "" {
		if err := validateProbeURL(strings.TrimSpace(*req.LeakProbeURL), s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	var updated KillSwitchPolicy
	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(policiesBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur KillSwitchPolicy
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		if cur.Version != *req.Version {
			return errVersionConflict
		}
		if req.FirewallBackend != nil {
			cur.FirewallBackend = strings.TrimSpace(*req.FirewallBackend)
		}
		if req.BlockIPv6Leaks != nil {
			cur.BlockIPv6Leaks = *req.BlockIPv6Leaks
		}
		if req.BlockDNSLeaks != nil {
			cur.BlockDNSLeaks = *req.BlockDNSLeaks
		}
		if req.LANBypassEnabled != nil {
			cur.LANBypassEnabled = *req.LANBypassEnabled
		}
		if req.AuditState != nil {
			cur.AuditState = *req.AuditState
		} else if !cur.BlockIPv6Leaks || !cur.BlockDNSLeaks {
			cur.AuditState = AuditStateLeakDetected
		} else if cur.AuditState == AuditStateLeakDetected {
			cur.AuditState = AuditStateSealed
		}
		if req.LeakProbeURL != nil {
			cur.LeakProbeURL = strings.TrimSpace(*req.LeakProbeURL)
		}
		cur.Version++
		cur.UpdatedBy = p.ActorID
		cur.UpdatedAt = s.now()
		s.signPolicy(&cur)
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
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_POLICY", err.Error())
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
		b := tx.Bucket(policiesBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur KillSwitchPolicy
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

func (s *Service) handleAudit(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	pol, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}

	probeURL := pol.LeakProbeURL
	if r.Body != nil {
		rawBody, readErr := readBody(r)
		if readErr == nil && len(strings.TrimSpace(string(rawBody))) > 0 {
			var req leakAuditRequest
			if err := json.Unmarshal(rawBody, &req); err != nil {
				auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
				return
			}
			if trimmed := strings.TrimSpace(req.LeakProbeURL); trimmed != "" {
				if err := validateProbeURL(trimmed, s.allowLoopbackForTest); err != nil {
					auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
					return
				}
				probeURL = trimmed
			}
		}
	}

	degraded := false
	fallbackCode := ""
	probeStatus := 0

	if probeURL == "" {
		degraded = true
		fallbackCode = ErrCodeProviderUnavailable
	} else {
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, probeURL, nil)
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
		b := tx.Bucket(policiesBucket)
		raw := b.Get(key)
		if raw == nil {
			return nil
		}
		var cur KillSwitchPolicy
		if json.Unmarshal(raw, &cur) != nil || cur.DeletedAt != nil {
			return nil
		}
		cur.DegradedFallbackUsed = degraded
		cur.LastAuditCode = fallbackCode
		cur.LastAuditAt = &now
		if degraded {
			cur.AuditState = AuditStateDegraded
		} else if cur.BlockIPv6Leaks && cur.BlockDNSLeaks {
			cur.AuditState = AuditStateSealed
		} else {
			cur.AuditState = AuditStateLeakDetected
		}
		cur.Version++
		cur.UpdatedAt = now
		cur.UpdatedBy = p.ActorID
		s.signPolicy(&cur)
		if buf, mErr := json.Marshal(cur); mErr == nil {
			_ = b.Put(key, buf)
			pol = cur
		}
		return nil
	})

	out, _ := json.Marshal(leakAuditResponse{
		PolicyID:             pol.ID,
		TenantID:             p.TenantID,
		DeviceID:             pol.DeviceID,
		AuditState:           pol.AuditState,
		DegradedFallbackUsed: degraded,
		FallbackCode:         fallbackCode,
		ProbeStatus:          probeStatus,
		Policy:               pol,
	})
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Service) loadActive(tenantID, id string) (KillSwitchPolicy, error) {
	var pol KillSwitchPolicy
	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(policiesBucket).Get(compositeKey(tenantID, id))
		if raw == nil {
			return errNotFound
		}
		if err := json.Unmarshal(raw, &pol); err != nil {
			return err
		}
		if pol.DeletedAt != nil {
			return errNotFound
		}
		return nil
	})
	return pol, err
}

func (s *Service) signPolicy(pol *KillSwitchPolicy) {
	digest := computeAttestationDigest(*pol)
	pol.AttestationDigest = digest
	pol.AttestationSignature = crypto.SignEd25519(s.privKey, []byte(digest))
}

func computeAttestationDigest(pol KillSwitchPolicy) string {
	canonical := fmt.Sprintf("%s|%s|%s|%s|%t|%t|%t|%s|%d",
		pol.TenantID, pol.ID, pol.DeviceID, pol.FirewallBackend,
		pol.BlockIPv6Leaks, pol.BlockDNSLeaks, pol.LANBypassEnabled,
		pol.AuditState, pol.Version)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

func isValidFirewallBackend(backend string) bool {
	return backend == BackendNftables || backend == BackendPF || backend == BackendWFP
}

func isValidAuditState(state string) bool {
	return state == AuditStateSealed || state == AuditStateLeakDetected || state == AuditStateDegraded
}

func compositeKey(tenantID, id string) []byte {
	return []byte(tenantID + ":" + id)
}

func validateProbeURL(raw string, allowLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("leak_probe_url must be a valid http or https URL")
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
