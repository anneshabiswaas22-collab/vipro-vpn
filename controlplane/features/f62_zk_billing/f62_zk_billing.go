package f62_zk_billing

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
	FeatureCode                = "R28-F62"
	CloudEventType             = "com.aether.r28.zero_knowledge_anonymous_billing.v1"
	CanonicalRoute             = "/api/v2/vipro_vpn/zero-knowledge-anonymous-billing"
	AliasRoute                 = "/api/v2/billing/zk-anonymous"
	ProviderCode               = "CORE62"
	ErrCodeProviderUnavailable = "CORE62_PROVIDER_UNAVAILABLE"

	TierPrivacyPro   = "privacy_pro"
	TierMeshTeam     = "mesh_team"
	TierEnterpriseZK = "enterprise_zk"

	maxBodyBytes = 1 << 20
)

var (
	vouchersBucket = []byte("f62_zk_vouchers")
	readRoles      = []string{"admin", "operator", "viewer", "reader"}
	writeRoles     = []string{"admin", "operator"}
)

var (
	errNotFound        = errors.New("zk billing voucher not found")
	errVersionConflict = errors.New("optimistic locking version conflict")
	errTombstoned      = errors.New("zk billing voucher is soft-deleted and cannot be resurrected")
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

type ZKBillingVoucher struct {
	ID                      string     `json:"id"`
	TenantID                string     `json:"tenant_id"`
	VoucherLabel            string     `json:"voucher_label"`
	PlanTier                string     `json:"plan_tier"`
	CreditDays              int        `json:"credit_days"`
	BlindedCommitmentSHA256 string     `json:"blinded_commitment_sha256"`
	VerificationURL         string     `json:"verification_url,omitempty"`
	ReceiptDigest           string     `json:"receipt_digest"`
	ReceiptSignature        string     `json:"receipt_signature"`
	DegradedFallbackUsed    bool       `json:"degraded_fallback_used"`
	LastProbeCode           string     `json:"last_probe_code,omitempty"`
	LastProbeAt             *time.Time `json:"last_probe_at,omitempty"`
	Version                 int        `json:"version"`
	CreatedBy               string     `json:"created_by"`
	UpdatedBy               string     `json:"updated_by"`
	CreatedAt               time.Time  `json:"created_at"`
	UpdatedAt               time.Time  `json:"updated_at"`
	DeletedAt               *time.Time `json:"deleted_at,omitempty"`
	DeletedBy               string     `json:"deleted_by,omitempty"`
}

type createVoucherRequest struct {
	ID               string `json:"id,omitempty"`
	VoucherLabel     string `json:"voucher_label"`
	PlanTier         string `json:"plan_tier"`
	CreditDays       int    `json:"credit_days"`
	BlindedTokenSeed string `json:"blinded_token_seed"`
	VerificationURL  string `json:"verification_url,omitempty"`
}

type patchVoucherRequest struct {
	Version         *int    `json:"version"`
	CreditDays      *int    `json:"credit_days,omitempty"`
	VerificationURL *string `json:"verification_url,omitempty"`
}

type verifyResponse struct {
	VoucherID            string           `json:"voucher_id"`
	TenantID             string           `json:"tenant_id"`
	DegradedFallbackUsed bool             `json:"degraded_fallback_used"`
	FallbackCode         string           `json:"fallback_code,omitempty"`
	ProbeStatus          int              `json:"probe_status,omitempty"`
	Voucher              ZKBillingVoucher `json:"voucher"`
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
		_, err := tx.CreateBucketIfNotExists(vouchersBucket)
		return err
	}); err != nil {
		return nil, fmt.Errorf("f62: init bucket: %w", err)
	}
	idem := cfg.Idempotency
	if idem == nil {
		var err error
		idem, err = idempotency.NewStore(cfg.DB)
		if err != nil {
			return nil, fmt.Errorf("f62: init idempotency: %w", err)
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

func ComputeBlindedCommitment(seed string) string {
	sum := sha256.Sum256([]byte("zk-blind-v1:" + strings.TrimSpace(seed)))
	return hex.EncodeToString(sum[:])
}

func (s *Service) VerifyVoucherReceipt(v ZKBillingVoucher) bool {
	digest := computeReceiptDigest(v)
	if subtle.ConstantTimeCompare([]byte(digest), []byte(v.ReceiptDigest)) != 1 {
		return false
	}
	return crypto.VerifyEd25519(s.pubKey, []byte(digest), v.ReceiptSignature)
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
		rec, found, err := s.idem.Lookup(p.TenantID, "f62:create", idemKey, rawBody)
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

	var req createVoucherRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	req.VoucherLabel = strings.TrimSpace(req.VoucherLabel)
	req.PlanTier = strings.TrimSpace(req.PlanTier)
	if req.VoucherLabel == "" || strings.TrimSpace(req.BlindedTokenSeed) == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "voucher_label and blinded_token_seed are required")
		return
	}
	if req.PlanTier != TierPrivacyPro && req.PlanTier != TierMeshTeam && req.PlanTier != TierEnterpriseZK {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_TIER", "plan_tier must be privacy_pro, mesh_team, or enterprise_zk")
		return
	}
	if req.CreditDays < 1 || req.CreditDays > 3650 {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_CREDITS", "credit_days must be between 1 and 3650")
		return
	}
	if strings.TrimSpace(req.VerificationURL) != "" {
		if err := validateProbeURL(strings.TrimSpace(req.VerificationURL), s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	now := s.now()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("zkv-%d-%d", now.Unix(), s.seq.Add(1))
	}
	v := ZKBillingVoucher{
		ID:                      id,
		TenantID:                p.TenantID,
		VoucherLabel:            req.VoucherLabel,
		PlanTier:                req.PlanTier,
		CreditDays:              req.CreditDays,
		BlindedCommitmentSHA256: ComputeBlindedCommitment(req.BlindedTokenSeed),
		VerificationURL:         strings.TrimSpace(req.VerificationURL),
		Version:                 1,
		CreatedBy:               p.ActorID,
		UpdatedBy:               p.ActorID,
		CreatedAt:               now,
		UpdatedAt:               now,
	}
	s.signVoucher(&v)

	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(vouchersBucket)
		if raw := b.Get(key); raw != nil {
			var existing ZKBillingVoucher
			if json.Unmarshal(raw, &existing) == nil && existing.DeletedAt != nil {
				return errTombstoned
			}
			return errors.New("zk billing voucher already exists")
		}
		buf, err := json.Marshal(v)
		if err != nil {
			return err
		}
		return b.Put(key, buf)
	})
	if err != nil {
		if errors.Is(err, errTombstoned) {
			auth.WriteJSONError(w, http.StatusConflict, "VOUCHER_TOMBSTONED", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusConflict, "VOUCHER_EXISTS", err.Error())
		return
	}

	respBytes, _ := json.Marshal(v)
	if idemKey != "" {
		_ = s.idem.Save(p.TenantID, "f62:create", idemKey, rawBody, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) handleList(w http.ResponseWriter, _ *http.Request, p auth.Principal) {
	items := make([]ZKBillingVoucher, 0)
	prefix := p.TenantID + ":"
	_ = s.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(vouchersBucket).ForEach(func(k, v []byte) error {
			if !strings.HasPrefix(string(k), prefix) {
				return nil
			}
			var item ZKBillingVoucher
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
	v, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	resp, _ := json.Marshal(v)
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handlePatch(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	rawBody, err := readBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	var req patchVoucherRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	if req.Version == nil || *req.Version < 1 {
		auth.WriteJSONError(w, http.StatusBadRequest, "VERSION_REQUIRED", "positive version is required")
		return
	}
	if req.CreditDays != nil && (*req.CreditDays < 1 || *req.CreditDays > 3650) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_CREDITS", "credit_days must be between 1 and 3650")
		return
	}
	if req.VerificationURL != nil && strings.TrimSpace(*req.VerificationURL) != "" {
		if err := validateProbeURL(strings.TrimSpace(*req.VerificationURL), s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	var updated ZKBillingVoucher
	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(vouchersBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur ZKBillingVoucher
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		if cur.Version != *req.Version {
			return errVersionConflict
		}
		if req.CreditDays != nil {
			cur.CreditDays = *req.CreditDays
		}
		if req.VerificationURL != nil {
			cur.VerificationURL = strings.TrimSpace(*req.VerificationURL)
		}
		cur.Version++
		cur.UpdatedBy = p.ActorID
		cur.UpdatedAt = s.now()
		s.signVoucher(&cur)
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
		b := tx.Bucket(vouchersBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur ZKBillingVoucher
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
	v, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	degraded := false
	fallbackCode := ""
	probeStatus := 0

	if v.VerificationURL == "" {
		degraded = true
		fallbackCode = ErrCodeProviderUnavailable
	} else {
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, v.VerificationURL, nil)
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
		b := tx.Bucket(vouchersBucket)
		raw := b.Get(key)
		if raw == nil {
			return nil
		}
		var cur ZKBillingVoucher
		if json.Unmarshal(raw, &cur) != nil || cur.DeletedAt != nil {
			return nil
		}
		cur.DegradedFallbackUsed = degraded
		cur.LastProbeCode = fallbackCode
		cur.LastProbeAt = &now
		cur.Version++
		cur.UpdatedAt = now
		cur.UpdatedBy = p.ActorID
		s.signVoucher(&cur)
		if buf, mErr := json.Marshal(cur); mErr == nil {
			_ = b.Put(key, buf)
			v = cur
		}
		return nil
	})

	out, _ := json.Marshal(verifyResponse{
		VoucherID:            v.ID,
		TenantID:             p.TenantID,
		DegradedFallbackUsed: degraded,
		FallbackCode:         fallbackCode,
		ProbeStatus:          probeStatus,
		Voucher:              v,
	})
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Service) loadActive(tenantID, id string) (ZKBillingVoucher, error) {
	var v ZKBillingVoucher
	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(vouchersBucket).Get(compositeKey(tenantID, id))
		if raw == nil {
			return errNotFound
		}
		if err := json.Unmarshal(raw, &v); err != nil {
			return err
		}
		if v.DeletedAt != nil {
			return errNotFound
		}
		return nil
	})
	return v, err
}

func (s *Service) signVoucher(v *ZKBillingVoucher) {
	digest := computeReceiptDigest(*v)
	v.ReceiptDigest = digest
	v.ReceiptSignature = crypto.SignEd25519(s.privKey, []byte(digest))
}

func computeReceiptDigest(v ZKBillingVoucher) string {
	canonical := fmt.Sprintf("%s|%s|%s|%s|%d|%s|%d",
		v.TenantID, v.ID, v.VoucherLabel, v.PlanTier, v.CreditDays, v.BlindedCommitmentSHA256, v.Version)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

func compositeKey(tenantID, id string) []byte {
	return []byte(tenantID + ":" + id)
}

func validateProbeURL(raw string, allowLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("verification_url must be a valid http or https URL")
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
