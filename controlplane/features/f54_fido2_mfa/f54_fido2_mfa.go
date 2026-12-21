package f54_fido2_mfa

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
	FeatureCode                = "R28-F54"
	CloudEventType             = "com.aether.r28.hardware_fido2_passkey_tunnel_mfa.v1"
	CanonicalRoute             = "/api/v2/vipro_vpn/hardware-fido2-passkey-tunnel-mfa"
	AliasRoute                 = "/api/v2/auth/fido2-tunnel-mfa"
	ProviderCode               = "CORE54"
	ErrCodeProviderUnavailable = "CORE54_PROVIDER_UNAVAILABLE"

	AuthenticatorYubiKey     = "yubikey"
	AuthenticatorPasskey     = "passkey"
	AuthenticatorPlatformTPM = "platform_tpm"

	MinReauthCadenceMins = 5
	MaxReauthCadenceMins = 1440

	VerifyStatePending          = "pending"
	VerifyStateVerified         = "verified"
	VerifyStateDegradedFallback = "degraded_fallback"

	maxRequestBodyBytes = 1 << 20
)

var (
	policiesBucket = []byte("f54_fido2_policies")
	readRoles      = []string{"admin", "operator", "viewer", "reader"}
	writeRoles     = []string{"admin", "operator"}
)

var (
	errNotFound        = errors.New("fido2 tunnel policy not found")
	errVersionConflict = errors.New("optimistic locking version conflict")
	errTombstoned      = errors.New("fido2 tunnel policy is soft-deleted and cannot be resurrected")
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

type FIDO2TunnelPolicy struct {
	ID                       string     `json:"id"`
	TenantID                 string     `json:"tenant_id"`
	RPID                     string     `json:"rp_id"`
	CredentialHash           string     `json:"credential_hash"`
	AuthenticatorType        string     `json:"authenticator_type"`
	ReauthCadenceMins        int        `json:"reauth_cadence_mins"`
	UserVerificationRequired bool       `json:"user_verification_required"`
	IdPStepUpURL             string     `json:"idp_step_up_url,omitempty"`
	VerifyState              string     `json:"verify_state"`
	ReceiptDigest            string     `json:"receipt_digest"`
	ReceiptSignature         string     `json:"receipt_signature"`
	DegradedFallbackUsed     bool       `json:"degraded_fallback_used"`
	LastVerifyCode           string     `json:"last_verify_code,omitempty"`
	LastVerifiedAt           *time.Time `json:"last_verified_at,omitempty"`
	Version                  int        `json:"version"`
	CreatedBy                string     `json:"created_by"`
	UpdatedBy                string     `json:"updated_by"`
	CreatedAt                time.Time  `json:"created_at"`
	UpdatedAt                time.Time  `json:"updated_at"`
	DeletedAt                *time.Time `json:"deleted_at,omitempty"`
	DeletedBy                string     `json:"deleted_by,omitempty"`
}

type createPolicyRequest struct {
	ID                       string `json:"id,omitempty"`
	RPID                     string `json:"rp_id"`
	CredentialID             string `json:"credential_id,omitempty"`
	CredentialHash           string `json:"credential_hash,omitempty"`
	AuthenticatorType        string `json:"authenticator_type"`
	ReauthCadenceMins        int    `json:"reauth_cadence_mins"`
	UserVerificationRequired bool   `json:"user_verification_required"`
	IdPStepUpURL             string `json:"idp_step_up_url,omitempty"`
}

type patchPolicyRequest struct {
	Version                  *int    `json:"version"`
	RPID                     *string `json:"rp_id,omitempty"`
	CredentialID             *string `json:"credential_id,omitempty"`
	CredentialHash           *string `json:"credential_hash,omitempty"`
	AuthenticatorType        *string `json:"authenticator_type,omitempty"`
	ReauthCadenceMins        *int    `json:"reauth_cadence_mins,omitempty"`
	UserVerificationRequired *bool   `json:"user_verification_required,omitempty"`
	IdPStepUpURL             *string `json:"idp_step_up_url,omitempty"`
}

type verifyStepUpResponse struct {
	PolicyID             string            `json:"policy_id"`
	TenantID             string            `json:"tenant_id"`
	VerifyState          string            `json:"verify_state"`
	DegradedFallbackUsed bool              `json:"degraded_fallback_used"`
	FallbackCode         string            `json:"fallback_code,omitempty"`
	ProbeStatus          int               `json:"probe_status,omitempty"`
	Policy               FIDO2TunnelPolicy `json:"policy"`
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
			return nil, fmt.Errorf("f54: generate ed25519 key: %w", err)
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
		return nil, fmt.Errorf("f54: init bucket: %w", err)
	}

	idem := cfg.Idempotency
	if idem == nil {
		var err error
		idem, err = idempotency.NewStore(cfg.DB)
		if err != nil {
			return nil, fmt.Errorf("f54: init idempotency: %w", err)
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

func (s *Service) VerifyReceiptSignature(p FIDO2TunnelPolicy) bool {
	digest := computeReceiptDigest(p)
	if digest != p.ReceiptDigest {
		return false
	}
	return crypto.VerifyEd25519(s.pubKey, []byte(digest), p.ReceiptSignature)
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
		rec, found, err := s.idem.Lookup(p.TenantID, "f54:create", idemKey, rawBody)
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

	rpID := strings.ToLower(strings.TrimSpace(req.RPID))
	if rpID == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_RP_ID", "rp_id is required")
		return
	}

	credHash, err := resolveCredentialHash(req.CredentialID, req.CredentialHash)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_CREDENTIAL", err.Error())
		return
	}

	authType := strings.ToLower(strings.TrimSpace(req.AuthenticatorType))
	if !isValidAuthenticatorType(authType) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_AUTHENTICATOR_TYPE", "authenticator_type must be yubikey, passkey, or platform_tpm")
		return
	}

	if req.ReauthCadenceMins < MinReauthCadenceMins || req.ReauthCadenceMins > MaxReauthCadenceMins {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REAUTH_CADENCE", "reauth_cadence_mins must be between 5 and 1440")
		return
	}

	stepUpURL := strings.TrimSpace(req.IdPStepUpURL)
	if stepUpURL != "" {
		if err := validateStepUpURL(stepUpURL, s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_IDP_URL", err.Error())
			return
		}
	}

	now := s.now()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("fido2-%d-%d", now.Unix(), s.seq.Add(1))
	}
	policy := FIDO2TunnelPolicy{
		ID:                       id,
		TenantID:                 p.TenantID,
		RPID:                     rpID,
		CredentialHash:           credHash,
		AuthenticatorType:        authType,
		ReauthCadenceMins:        req.ReauthCadenceMins,
		UserVerificationRequired: req.UserVerificationRequired,
		IdPStepUpURL:             stepUpURL,
		VerifyState:              VerifyStatePending,
		Version:                  1,
		CreatedBy:                p.ActorID,
		UpdatedBy:                p.ActorID,
		CreatedAt:                now,
		UpdatedAt:                now,
	}
	s.signPolicy(&policy)

	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(policiesBucket)
		if raw := b.Get(key); raw != nil {
			var existing FIDO2TunnelPolicy
			if json.Unmarshal(raw, &existing) == nil && existing.DeletedAt != nil {
				return errTombstoned
			}
			return errors.New("fido2 tunnel policy already exists")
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
		_ = s.idem.Save(p.TenantID, "f54:create", idemKey, rawBody, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) handleList(w http.ResponseWriter, _ *http.Request, p auth.Principal) {
	items := make([]FIDO2TunnelPolicy, 0)
	prefix := p.TenantID + ":"
	_ = s.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(policiesBucket).ForEach(func(k, v []byte) error {
			if !strings.HasPrefix(string(k), prefix) {
				return nil
			}
			var pol FIDO2TunnelPolicy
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
	if req.RPID != nil && strings.TrimSpace(*req.RPID) == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_RP_ID", "rp_id cannot be empty")
		return
	}
	if req.AuthenticatorType != nil {
		if !isValidAuthenticatorType(strings.ToLower(strings.TrimSpace(*req.AuthenticatorType))) {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_AUTHENTICATOR_TYPE", "authenticator_type must be yubikey, passkey, or platform_tpm")
			return
		}
	}
	if req.ReauthCadenceMins != nil {
		if *req.ReauthCadenceMins < MinReauthCadenceMins || *req.ReauthCadenceMins > MaxReauthCadenceMins {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REAUTH_CADENCE", "reauth_cadence_mins must be between 5 and 1440")
			return
		}
	}
	var newCredHash string
	hasCredUpdate := req.CredentialID != nil || req.CredentialHash != nil
	if hasCredUpdate {
		cid := ""
		ch := ""
		if req.CredentialID != nil {
			cid = *req.CredentialID
		}
		if req.CredentialHash != nil {
			ch = *req.CredentialHash
		}
		newCredHash, err = resolveCredentialHash(cid, ch)
		if err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_CREDENTIAL", err.Error())
			return
		}
	}
	if req.IdPStepUpURL != nil && strings.TrimSpace(*req.IdPStepUpURL) != "" {
		if err := validateStepUpURL(strings.TrimSpace(*req.IdPStepUpURL), s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_IDP_URL", err.Error())
			return
		}
	}

	var updated FIDO2TunnelPolicy
	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(policiesBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur FIDO2TunnelPolicy
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		if cur.Version != *req.Version {
			return errVersionConflict
		}
		if req.RPID != nil {
			cur.RPID = strings.ToLower(strings.TrimSpace(*req.RPID))
		}
		if hasCredUpdate {
			cur.CredentialHash = newCredHash
		}
		if req.AuthenticatorType != nil {
			cur.AuthenticatorType = strings.ToLower(strings.TrimSpace(*req.AuthenticatorType))
		}
		if req.ReauthCadenceMins != nil {
			cur.ReauthCadenceMins = *req.ReauthCadenceMins
		}
		if req.UserVerificationRequired != nil {
			cur.UserVerificationRequired = *req.UserVerificationRequired
		}
		if req.IdPStepUpURL != nil {
			cur.IdPStepUpURL = strings.TrimSpace(*req.IdPStepUpURL)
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
		var cur FIDO2TunnelPolicy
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
	pol, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	degraded := false
	fallbackCode := ""
	probeStatus := 0

	if pol.IdPStepUpURL == "" {
		degraded = true
		fallbackCode = ErrCodeProviderUnavailable
	} else {
		if err := validateStepUpURL(pol.IdPStepUpURL, s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_IDP_URL", err.Error())
			return
		}
		req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, pol.IdPStepUpURL, nil)
		if err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_IDP_URL", err.Error())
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
		var cur FIDO2TunnelPolicy
		if json.Unmarshal(raw, &cur) != nil || cur.DeletedAt != nil {
			return nil
		}
		cur.DegradedFallbackUsed = degraded
		cur.LastVerifyCode = fallbackCode
		cur.LastVerifiedAt = &now
		if degraded {
			cur.VerifyState = VerifyStateDegradedFallback
		} else {
			cur.VerifyState = VerifyStateVerified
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

	out, _ := json.Marshal(verifyStepUpResponse{
		PolicyID:             pol.ID,
		TenantID:             p.TenantID,
		VerifyState:          pol.VerifyState,
		DegradedFallbackUsed: degraded,
		FallbackCode:         fallbackCode,
		ProbeStatus:          probeStatus,
		Policy:               pol,
	})
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Service) loadActive(tenantID, id string) (FIDO2TunnelPolicy, error) {
	var pol FIDO2TunnelPolicy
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

func (s *Service) signPolicy(pol *FIDO2TunnelPolicy) {
	digest := computeReceiptDigest(*pol)
	pol.ReceiptDigest = digest
	pol.ReceiptSignature = crypto.SignEd25519(s.privKey, []byte(digest))
}

func computeReceiptDigest(pol FIDO2TunnelPolicy) string {
	canonical := fmt.Sprintf("%s|%s|%s|%s|%s|%d|%t|%s|%d",
		pol.TenantID,
		pol.ID,
		pol.RPID,
		pol.CredentialHash,
		pol.AuthenticatorType,
		pol.ReauthCadenceMins,
		pol.UserVerificationRequired,
		pol.VerifyState,
		pol.Version,
	)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

func resolveCredentialHash(credID, credHash string) (string, error) {
	cid := strings.TrimSpace(credID)
	ch := strings.ToLower(strings.TrimSpace(credHash))
	if ch != "" {
		if len(ch) != 64 {
			return "", errors.New("credential_hash must be a 64-character SHA-256 hex string")
		}
		if _, err := hex.DecodeString(ch); err != nil {
			return "", errors.New("credential_hash must be valid hexadecimal")
		}
		return ch, nil
	}
	if cid == "" {
		return "", errors.New("credential_hash or credential_id is required")
	}
	sum := sha256.Sum256([]byte(cid))
	return hex.EncodeToString(sum[:]), nil
}

func isValidAuthenticatorType(t string) bool {
	return t == AuthenticatorYubiKey || t == AuthenticatorPasskey || t == AuthenticatorPlatformTPM
}

func compositeKey(tenantID, id string) []byte {
	return []byte(tenantID + ":" + id)
}

func validateStepUpURL(raw string, allowLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("idp_step_up_url must be a valid http or https URL")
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
