package f49_jit_access

import (
	"bytes"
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
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/resilienthttp"
)

const (
	FeatureCode                = "R28-F49"
	CloudEventType             = "com.aether.r28.just_in_time_jit_privileged_access.v1"
	CanonicalRoute             = "/api/v2/vipro_vpn/just-in-time-jit-privileged-access"
	AliasRoute                 = "/api/v2/ztna/jit-access"
	ProviderCode               = "OWN05"
	ErrCodeProviderUnavailable = "OWN05_PROVIDER_UNAVAILABLE"

	StatePending  = "pending"
	StateApproved = "approved"
	StateExpired  = "expired"
	StateRevoked  = "revoked"

	MinTTLMinutes = 5
	MaxTTLMinutes = 480

	maxRequestBodyBytes = 1 << 20
)

var (
	grantsBucket = []byte("f49_jit_grants")
	readRoles    = []string{"admin", "operator", "viewer", "reader"}
	writeRoles   = []string{"admin", "operator"}
)

var (
	errNotFound        = errors.New("jit access grant not found")
	errVersionConflict = errors.New("optimistic locking version conflict")
	errTombstoned      = errors.New("jit access grant is soft-deleted and cannot be resurrected")
)

type Config struct {
	DB                   *bbolt.DB
	Guard                *auth.Guard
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
	hmacKey              []byte
	idem                 *idempotency.Store
	limiter              *ratelimit.Limiter
	client               *resilienthttp.Client
	allowLoopbackForTest bool
	now                  func() time.Time
	seq                  atomic.Uint64
}

type JITAccessGrant struct {
	ID                   string     `json:"id"`
	TenantID             string     `json:"tenant_id"`
	TargetResource       string     `json:"target_resource"`
	Justification        string     `json:"justification"`
	TTLMinutes           int        `json:"ttl_minutes"`
	EscalationApprovers  []string   `json:"escalation_approvers"`
	GrantState           string     `json:"grant_state"`
	ApprovalWebhookURL   string     `json:"approval_webhook_url,omitempty"`
	ExpiresAt            time.Time  `json:"expires_at"`
	LedgerDigest         string     `json:"ledger_digest"`
	LedgerSignature      string     `json:"ledger_signature"`
	DegradedFallbackUsed bool       `json:"degraded_fallback_used"`
	LastDispatchCode     string     `json:"last_dispatch_code,omitempty"`
	LastDispatchAt       *time.Time `json:"last_dispatch_at,omitempty"`
	Version              int        `json:"version"`
	CreatedBy            string     `json:"created_by"`
	UpdatedBy            string     `json:"updated_by"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
	DeletedAt            *time.Time `json:"deleted_at,omitempty"`
	DeletedBy            string     `json:"deleted_by,omitempty"`
}

type createGrantRequest struct {
	ID                  string   `json:"id,omitempty"`
	TargetResource      string   `json:"target_resource"`
	Justification       string   `json:"justification"`
	TTLMinutes          int      `json:"ttl_minutes"`
	EscalationApprovers []string `json:"escalation_approvers"`
	GrantState          string   `json:"grant_state,omitempty"`
	ApprovalWebhookURL  string   `json:"approval_webhook_url,omitempty"`
}

type patchGrantRequest struct {
	Version             *int     `json:"version"`
	TargetResource      *string  `json:"target_resource,omitempty"`
	Justification       *string  `json:"justification,omitempty"`
	TTLMinutes          *int     `json:"ttl_minutes,omitempty"`
	EscalationApprovers []string `json:"escalation_approvers,omitempty"`
	GrantState          *string  `json:"grant_state,omitempty"`
	ApprovalWebhookURL  *string  `json:"approval_webhook_url,omitempty"`
}

type dispatchWebhookPayload struct {
	EventType           string    `json:"event_type"`
	GrantID             string    `json:"grant_id"`
	TenantID            string    `json:"tenant_id"`
	TargetResource      string    `json:"target_resource"`
	Justification       string    `json:"justification"`
	TTLMinutes          int       `json:"ttl_minutes"`
	EscalationApprovers []string  `json:"escalation_approvers"`
	GrantState          string    `json:"grant_state"`
	LedgerSignature     string    `json:"ledger_signature"`
	RequestedBy         string    `json:"requested_by"`
	RequestedAt         time.Time `json:"requested_at"`
}

type dispatchResponse struct {
	GrantID              string         `json:"grant_id"`
	TenantID             string         `json:"tenant_id"`
	EventType            string         `json:"event_type"`
	GrantState           string         `json:"grant_state"`
	DegradedFallbackUsed bool           `json:"degraded_fallback_used"`
	FallbackCode         string         `json:"fallback_code,omitempty"`
	DispatchStatus       int            `json:"dispatch_status,omitempty"`
	Grant                JITAccessGrant `json:"grant"`
}

func NewService(cfg Config) (*Service, error) {
	if cfg.DB == nil {
		return nil, errors.New("bbolt db is required")
	}
	if cfg.Guard == nil {
		return nil, errors.New("auth guard is required")
	}
	if len(cfg.HMACKey) != 32 {
		return nil, errors.New("hmac key must be 32 bytes")
	}
	if err := cfg.DB.Update(func(tx *bbolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(grantsBucket)
		return err
	}); err != nil {
		return nil, fmt.Errorf("f49: init bucket: %w", err)
	}
	idem := cfg.Idempotency
	if idem == nil {
		var err error
		idem, err = idempotency.NewStore(cfg.DB)
		if err != nil {
			return nil, fmt.Errorf("f49: init idempotency: %w", err)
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
		hmacKey:              append([]byte(nil), cfg.HMACKey...),
		idem:                 idem,
		limiter:              limiter,
		client:               client,
		allowLoopbackForTest: cfg.AllowLoopbackForTest,
		now:                  nowFn,
	}, nil
}

func (s *Service) VerifyLedgerSignature(g JITAccessGrant) bool {
	digest := computeLedgerDigest(g)
	if subtle.ConstantTimeCompare([]byte(digest), []byte(g.LedgerDigest)) != 1 {
		return false
	}
	mac := hmac.New(sha256.New, s.hmacKey)
	_, _ = mac.Write([]byte(digest))
	expected := hex.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(expected), []byte(g.LedgerSignature)) == 1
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
	case len(parts) == 2 && parts[1] == "dispatch" && r.Method == http.MethodPost:
		s.handleDispatch(w, r, p, parts[0])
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
		rec, found, err := s.idem.Lookup(p.TenantID, "f49:create", idemKey, rawBody)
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

	var req createGrantRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	req.TargetResource = strings.TrimSpace(req.TargetResource)
	req.Justification = strings.TrimSpace(req.Justification)
	if req.TargetResource == "" || req.Justification == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "target_resource and justification are required")
		return
	}
	if req.TTLMinutes < MinTTLMinutes || req.TTLMinutes > MaxTTLMinutes {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_TTL", "ttl_minutes must be between 5 and 480")
		return
	}
	approvers := normalizeApprovers(req.EscalationApprovers)
	if len(approvers) == 0 {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_APPROVERS", "at least one escalation_approver is required")
		return
	}
	state := strings.TrimSpace(req.GrantState)
	if state == "" {
		state = StatePending
	}
	if !isValidGrantState(state) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_STATE", "grant_state must be pending, approved, expired, or revoked")
		return
	}
	webhookURL := strings.TrimSpace(req.ApprovalWebhookURL)
	if webhookURL != "" {
		if err := validateWebhookURL(webhookURL, s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_WEBHOOK_URL", err.Error())
			return
		}
	}

	now := s.now()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("jit-%d-%d", now.Unix(), s.seq.Add(1))
	}

	grant := JITAccessGrant{
		ID:                  id,
		TenantID:            p.TenantID,
		TargetResource:      req.TargetResource,
		Justification:       req.Justification,
		TTLMinutes:          req.TTLMinutes,
		EscalationApprovers: approvers,
		GrantState:          state,
		ApprovalWebhookURL:  webhookURL,
		ExpiresAt:           now.Add(time.Duration(req.TTLMinutes) * time.Minute),
		Version:             1,
		CreatedBy:           p.ActorID,
		UpdatedBy:           p.ActorID,
		CreatedAt:           now,
		UpdatedAt:           now,
	}
	s.signGrant(&grant)

	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(grantsBucket)
		if raw := b.Get(key); raw != nil {
			var existing JITAccessGrant
			if json.Unmarshal(raw, &existing) == nil && existing.DeletedAt != nil {
				return errTombstoned
			}
			return errors.New("jit access grant already exists")
		}
		buf, err := json.Marshal(grant)
		if err != nil {
			return err
		}
		return b.Put(key, buf)
	})
	if err != nil {
		if errors.Is(err, errTombstoned) {
			auth.WriteJSONError(w, http.StatusConflict, "GRANT_TOMBSTONED", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusConflict, "GRANT_EXISTS", err.Error())
		return
	}

	respBytes, _ := json.Marshal(grant)
	if idemKey != "" {
		_ = s.idem.Save(p.TenantID, "f49:create", idemKey, rawBody, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) handleList(w http.ResponseWriter, _ *http.Request, p auth.Principal) {
	items := make([]JITAccessGrant, 0)
	prefix := p.TenantID + ":"
	_ = s.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(grantsBucket).ForEach(func(k, v []byte) error {
			if !strings.HasPrefix(string(k), prefix) {
				return nil
			}
			var g JITAccessGrant
			if json.Unmarshal(v, &g) == nil && g.DeletedAt == nil {
				items = append(items, g)
			}
			return nil
		})
	})
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	resp, _ := json.Marshal(map[string]any{"items": items, "count": len(items)})
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handleGet(w http.ResponseWriter, _ *http.Request, p auth.Principal, id string) {
	grant, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	resp, _ := json.Marshal(grant)
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handlePatch(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	rawBody, err := readBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	var req patchGrantRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	if req.Version == nil || *req.Version < 1 {
		auth.WriteJSONError(w, http.StatusBadRequest, "VERSION_REQUIRED", "positive version is required")
		return
	}
	if req.TargetResource != nil && strings.TrimSpace(*req.TargetResource) == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "target_resource cannot be empty")
		return
	}
	if req.Justification != nil && strings.TrimSpace(*req.Justification) == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "justification cannot be empty")
		return
	}
	if req.TTLMinutes != nil && (*req.TTLMinutes < MinTTLMinutes || *req.TTLMinutes > MaxTTLMinutes) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_TTL", "ttl_minutes must be between 5 and 480")
		return
	}
	if req.GrantState != nil && !isValidGrantState(strings.TrimSpace(*req.GrantState)) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_STATE", "grant_state must be pending, approved, expired, or revoked")
		return
	}
	if req.EscalationApprovers != nil && len(normalizeApprovers(req.EscalationApprovers)) == 0 {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_APPROVERS", "escalation_approvers cannot be empty")
		return
	}
	if req.ApprovalWebhookURL != nil && strings.TrimSpace(*req.ApprovalWebhookURL) != "" {
		if err := validateWebhookURL(strings.TrimSpace(*req.ApprovalWebhookURL), s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_WEBHOOK_URL", err.Error())
			return
		}
	}

	var updated JITAccessGrant
	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(grantsBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur JITAccessGrant
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		if cur.Version != *req.Version {
			return errVersionConflict
		}
		now := s.now()
		if req.TargetResource != nil {
			cur.TargetResource = strings.TrimSpace(*req.TargetResource)
		}
		if req.Justification != nil {
			cur.Justification = strings.TrimSpace(*req.Justification)
		}
		if req.TTLMinutes != nil {
			cur.TTLMinutes = *req.TTLMinutes
			cur.ExpiresAt = now.Add(time.Duration(cur.TTLMinutes) * time.Minute)
		}
		if req.EscalationApprovers != nil {
			cur.EscalationApprovers = normalizeApprovers(req.EscalationApprovers)
		}
		if req.GrantState != nil {
			cur.GrantState = strings.TrimSpace(*req.GrantState)
		}
		if req.ApprovalWebhookURL != nil {
			cur.ApprovalWebhookURL = strings.TrimSpace(*req.ApprovalWebhookURL)
		}
		cur.Version++
		cur.UpdatedBy = p.ActorID
		cur.UpdatedAt = now
		s.signGrant(&cur)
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
		b := tx.Bucket(grantsBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur JITAccessGrant
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		now := s.now()
		cur.GrantState = StateRevoked
		cur.DeletedAt = &now
		cur.DeletedBy = p.ActorID
		cur.UpdatedAt = now
		cur.UpdatedBy = p.ActorID
		cur.Version++
		s.signGrant(&cur)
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
	resp, _ := json.Marshal(map[string]any{"id": id, "deleted": true, "grant_state": StateRevoked, "version": version})
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handleDispatch(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	grant, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}

	degraded := false
	fallbackCode := ""
	dispatchStatus := 0
	now := s.now()

	if grant.ApprovalWebhookURL == "" {
		degraded = true
		fallbackCode = ErrCodeProviderUnavailable
	} else {
		payload, _ := json.Marshal(dispatchWebhookPayload{
			EventType:           CloudEventType,
			GrantID:             grant.ID,
			TenantID:            grant.TenantID,
			TargetResource:      grant.TargetResource,
			Justification:       grant.Justification,
			TTLMinutes:          grant.TTLMinutes,
			EscalationApprovers: grant.EscalationApprovers,
			GrantState:          grant.GrantState,
			LedgerSignature:     grant.LedgerSignature,
			RequestedBy:         p.ActorID,
			RequestedAt:         now,
		})
		req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, grant.ApprovalWebhookURL, bytes.NewReader(payload))
		if err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_WEBHOOK_URL", err.Error())
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, doErr := s.client.Do(r.Context(), p.TenantID, req)
		if doErr != nil {
			degraded = true
			fallbackCode = ErrCodeProviderUnavailable
		} else {
			dispatchStatus = resp.StatusCode
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
				degraded = true
				fallbackCode = ErrCodeProviderUnavailable
			}
		}
	}

	key := compositeKey(p.TenantID, id)
	_ = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(grantsBucket)
		raw := b.Get(key)
		if raw == nil {
			return nil
		}
		var cur JITAccessGrant
		if json.Unmarshal(raw, &cur) != nil || cur.DeletedAt != nil {
			return nil
		}
		cur.DegradedFallbackUsed = degraded
		cur.LastDispatchCode = fallbackCode
		cur.LastDispatchAt = &now
		cur.Version++
		cur.UpdatedAt = now
		cur.UpdatedBy = p.ActorID
		s.signGrant(&cur)
		if buf, mErr := json.Marshal(cur); mErr == nil {
			_ = b.Put(key, buf)
			grant = cur
		}
		return nil
	})

	out, _ := json.Marshal(dispatchResponse{
		GrantID:              grant.ID,
		TenantID:             p.TenantID,
		EventType:            CloudEventType,
		GrantState:           grant.GrantState,
		DegradedFallbackUsed: degraded,
		FallbackCode:         fallbackCode,
		DispatchStatus:       dispatchStatus,
		Grant:                grant,
	})
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Service) loadActive(tenantID, id string) (JITAccessGrant, error) {
	var g JITAccessGrant
	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(grantsBucket).Get(compositeKey(tenantID, id))
		if raw == nil {
			return errNotFound
		}
		if err := json.Unmarshal(raw, &g); err != nil {
			return err
		}
		if g.DeletedAt != nil {
			return errNotFound
		}
		return nil
	})
	return g, err
}

func (s *Service) signGrant(g *JITAccessGrant) {
	digest := computeLedgerDigest(*g)
	g.LedgerDigest = digest
	mac := hmac.New(sha256.New, s.hmacKey)
	_, _ = mac.Write([]byte(digest))
	g.LedgerSignature = hex.EncodeToString(mac.Sum(nil))
}

func computeLedgerDigest(g JITAccessGrant) string {
	approvers := normalizeApprovers(g.EscalationApprovers)
	sort.Strings(approvers)
	canonical := fmt.Sprintf("%s|%s|%s|%s|%d|%s|%s|%d",
		g.TenantID, g.ID, g.TargetResource, g.Justification, g.TTLMinutes, strings.Join(approvers, ","), g.GrantState, g.Version)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

func normalizeApprovers(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, a := range in {
		trimmed := strings.TrimSpace(a)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

func isValidGrantState(state string) bool {
	switch state {
	case StatePending, StateApproved, StateExpired, StateRevoked:
		return true
	default:
		return false
	}
}

func compositeKey(tenantID, id string) []byte {
	return []byte(tenantID + ":" + id)
}

func validateWebhookURL(raw string, allowLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("approval_webhook_url must be a valid http or https URL")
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
