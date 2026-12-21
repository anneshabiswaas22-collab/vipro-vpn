package f43_rebac_acl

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
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/resilienthttp"
)

const (
	FeatureCode                = "R28-F43"
	CloudEventType             = "com.aether.r28.r22_rebac_dynamic_acl_policy_engine.v1"
	CanonicalRoute             = "/api/v2/vipro_vpn/r22-rebac-dynamic-acl-policy-engine"
	AliasRoute                 = "/api/v2/ztna/rebac-acl"
	ProviderCode               = "OWN19"
	ErrCodeProviderUnavailable = "OWN19_PROVIDER_UNAVAILABLE"

	ActionAllow = "allow"
	ActionDeny  = "deny"

	SyncStatePending  = "pending"
	SyncStateSynced   = "synced"
	SyncStateDegraded = "degraded"
	SyncStateRevoked  = "revoked"

	maxRequestBodyBytes = 1 << 20
)

var (
	policiesBucket = []byte("f43_rebac_policies")
	auditBucket    = []byte("f43_acl_audit")
	readRoles      = []string{"admin", "operator", "viewer", "reader"}
	writeRoles     = []string{"admin", "operator"}
)

var (
	errNotFound        = errors.New("dynamic acl policy not found")
	errVersionConflict = errors.New("optimistic locking version conflict")
	errTombstoned      = errors.New("dynamic acl policy is soft-deleted and cannot be resurrected")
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

type RelationTuple struct {
	SubjectGroup string   `json:"subject_group"`
	Relation     string   `json:"relation"`
	TargetCIDRs  []string `json:"target_cidrs"`
	ZedToken     string   `json:"zed_token"`
	Action       string   `json:"action"`
}

type WireGuardACLRule struct {
	RuleID       string `json:"rule_id"`
	SubjectGroup string `json:"subject_group"`
	Relation     string `json:"relation"`
	CIDR         string `json:"cidr"`
	Action       string `json:"action"`
	Priority     int    `json:"priority"`
	ZedToken     string `json:"zed_token"`
}

type AuditRecord struct {
	ID         string    `json:"id"`
	TenantID   string    `json:"tenant_id"`
	PolicyID   string    `json:"policy_id"`
	EventType  string    `json:"event_type"`
	Action     string    `json:"action"`
	ActorID    string    `json:"actor_id"`
	Version    int       `json:"version"`
	SnapDigest string    `json:"snapshot_digest"`
	OccurredAt time.Time `json:"occurred_at"`
}

type DynamicACLPolicy struct {
	ID                   string             `json:"id"`
	TenantID             string             `json:"tenant_id"`
	PolicyName           string             `json:"policy_name"`
	SubjectGroup         string             `json:"subject_group"`
	Relation             string             `json:"relation"`
	TargetCIDRs          []string           `json:"target_cidrs"`
	ZedToken             string             `json:"zed_token"`
	Action               string             `json:"action"`
	Tuples               []RelationTuple    `json:"tuples,omitempty"`
	CompiledRules        []WireGuardACLRule `json:"compiled_rules"`
	SnapshotDigest       string             `json:"snapshot_digest"`
	SnapshotSignature    string             `json:"snapshot_signature"`
	AuthzedProbeURL      string             `json:"authzed_probe_url,omitempty"`
	SyncState            string             `json:"sync_state"`
	DegradedFallbackUsed bool               `json:"degraded_fallback_used"`
	LastProbeCode        string             `json:"last_probe_code,omitempty"`
	LastProbeAt          *time.Time         `json:"last_probe_at,omitempty"`
	Version              int                `json:"version"`
	CreatedBy            string             `json:"created_by"`
	UpdatedBy            string             `json:"updated_by"`
	CreatedAt            time.Time          `json:"created_at"`
	UpdatedAt            time.Time          `json:"updated_at"`
	DeletedAt            *time.Time         `json:"deleted_at,omitempty"`
	DeletedBy            string             `json:"deleted_by,omitempty"`
}

type createPolicyRequest struct {
	ID              string          `json:"id,omitempty"`
	PolicyName      string          `json:"policy_name"`
	SubjectGroup    string          `json:"subject_group"`
	Relation        string          `json:"relation"`
	TargetCIDRs     []string        `json:"target_cidrs"`
	ZedToken        string          `json:"zed_token"`
	Action          string          `json:"action"`
	Tuples          []RelationTuple `json:"tuples,omitempty"`
	AuthzedProbeURL string          `json:"authzed_probe_url,omitempty"`
}

type patchPolicyRequest struct {
	Version         *int            `json:"version"`
	PolicyName      *string         `json:"policy_name,omitempty"`
	SubjectGroup    *string         `json:"subject_group,omitempty"`
	Relation        *string         `json:"relation,omitempty"`
	TargetCIDRs     []string        `json:"target_cidrs,omitempty"`
	ZedToken        *string         `json:"zed_token,omitempty"`
	Action          *string         `json:"action,omitempty"`
	Tuples          []RelationTuple `json:"tuples,omitempty"`
	AuthzedProbeURL *string         `json:"authzed_probe_url,omitempty"`
}

type syncResponse struct {
	PolicyID             string             `json:"policy_id"`
	TenantID             string             `json:"tenant_id"`
	SyncState            string             `json:"sync_state"`
	DegradedFallbackUsed bool               `json:"degraded_fallback_used"`
	FallbackCode         string             `json:"fallback_code,omitempty"`
	ProbeStatus          int                `json:"probe_status,omitempty"`
	CompiledRules        []WireGuardACLRule `json:"compiled_rules"`
	SnapshotDigest       string             `json:"snapshot_digest"`
	SnapshotSignature    string             `json:"snapshot_signature"`
	Policy               DynamicACLPolicy   `json:"policy"`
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
		if _, err := tx.CreateBucketIfNotExists(policiesBucket); err != nil {
			return err
		}
		_, err := tx.CreateBucketIfNotExists(auditBucket)
		return err
	}); err != nil {
		return nil, fmt.Errorf("f43: init buckets: %w", err)
	}

	idem := cfg.Idempotency
	if idem == nil {
		var err error
		idem, err = idempotency.NewStore(cfg.DB)
		if err != nil {
			return nil, fmt.Errorf("f43: init idempotency: %w", err)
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
	hmacCopy := append([]byte(nil), cfg.HMACKey...)

	return &Service{
		db:                   cfg.DB,
		guard:                cfg.Guard,
		hmacKey:              hmacCopy,
		idem:                 idem,
		limiter:              limiter,
		client:               client,
		allowLoopbackForTest: cfg.AllowLoopbackForTest,
		now:                  nowFn,
	}, nil
}

func (s *Service) VerifySnapshotSignature(pol DynamicACLPolicy) bool {
	digest := computeSnapshotDigest(pol)
	if subtle.ConstantTimeCompare([]byte(digest), []byte(pol.SnapshotDigest)) != 1 {
		return false
	}
	mac := hmac.New(sha256.New, s.hmacKey)
	_, _ = mac.Write([]byte(digest))
	expected := hex.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(expected), []byte(pol.SnapshotSignature)) == 1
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
	case len(parts) == 2 && parts[1] == "sync" && r.Method == http.MethodPost:
		s.handleSync(w, r, p, parts[0])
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
		rec, found, err := s.idem.Lookup(p.TenantID, "f43:create", idemKey, rawBody)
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
	req.PolicyName = strings.TrimSpace(req.PolicyName)
	req.SubjectGroup = strings.TrimSpace(req.SubjectGroup)
	req.Relation = strings.TrimSpace(req.Relation)
	req.ZedToken = strings.TrimSpace(req.ZedToken)
	req.Action = strings.ToLower(strings.TrimSpace(req.Action))
	req.AuthzedProbeURL = strings.TrimSpace(req.AuthzedProbeURL)

	if req.PolicyName == "" || req.SubjectGroup == "" || req.Relation == "" || req.ZedToken == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "policy_name, subject_group, relation, and zed_token are required")
		return
	}
	if req.Action != ActionAllow && req.Action != ActionDeny {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_ACTION", "action must be allow or deny")
		return
	}
	cidrs, err := normalizeAndValidateCIDRs(req.TargetCIDRs)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_CIDR", err.Error())
		return
	}
	tuples, err := normalizeTuples(req.Tuples)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_TUPLES", err.Error())
		return
	}
	if req.AuthzedProbeURL != "" {
		if err := validateProbeURL(req.AuthzedProbeURL, s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	now := s.now()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("acl-%d-%d", now.Unix(), s.seq.Add(1))
	}

	pol := DynamicACLPolicy{
		ID:              id,
		TenantID:        p.TenantID,
		PolicyName:      req.PolicyName,
		SubjectGroup:    req.SubjectGroup,
		Relation:        req.Relation,
		TargetCIDRs:     cidrs,
		ZedToken:        req.ZedToken,
		Action:          req.Action,
		Tuples:          tuples,
		AuthzedProbeURL: req.AuthzedProbeURL,
		SyncState:       SyncStatePending,
		Version:         1,
		CreatedBy:       p.ActorID,
		UpdatedBy:       p.ActorID,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	pol.CompiledRules = compileWireGuardRules(pol)
	s.signPolicy(&pol)

	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(policiesBucket)
		if raw := b.Get(key); raw != nil {
			var existing DynamicACLPolicy
			if json.Unmarshal(raw, &existing) == nil && existing.DeletedAt != nil {
				return errTombstoned
			}
			return errors.New("dynamic acl policy already exists")
		}
		buf, err := json.Marshal(pol)
		if err != nil {
			return err
		}
		if err := b.Put(key, buf); err != nil {
			return err
		}
		return s.appendAuditTx(tx, pol, "policy.created", p.ActorID, now)
	})
	if err != nil {
		if errors.Is(err, errTombstoned) {
			auth.WriteJSONError(w, http.StatusConflict, "POLICY_TOMBSTONED", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusConflict, "POLICY_EXISTS", err.Error())
		return
	}

	respBytes, _ := json.Marshal(pol)
	if idemKey != "" {
		_ = s.idem.Save(p.TenantID, "f43:create", idemKey, rawBody, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) handleList(w http.ResponseWriter, _ *http.Request, p auth.Principal) {
	items := make([]DynamicACLPolicy, 0)
	prefix := p.TenantID + ":"
	_ = s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(policiesBucket)
		return b.ForEach(func(k, v []byte) error {
			if !strings.HasPrefix(string(k), prefix) {
				return nil
			}
			var pol DynamicACLPolicy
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
		auth.WriteJSONError(w, http.StatusBadRequest, "VERSION_REQUIRED", "positive version is required for optimistic locking")
		return
	}
	if req.Action != nil {
		act := strings.ToLower(strings.TrimSpace(*req.Action))
		if act != ActionAllow && act != ActionDeny {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_ACTION", "action must be allow or deny")
			return
		}
		req.Action = &act
	}
	var normCIDRs []string
	if len(req.TargetCIDRs) > 0 {
		normCIDRs, err = normalizeAndValidateCIDRs(req.TargetCIDRs)
		if err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_CIDR", err.Error())
			return
		}
	}
	var normTuples []RelationTuple
	if req.Tuples != nil {
		normTuples, err = normalizeTuples(req.Tuples)
		if err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_TUPLES", err.Error())
			return
		}
	}
	if req.AuthzedProbeURL != nil && strings.TrimSpace(*req.AuthzedProbeURL) != "" {
		if err := validateProbeURL(strings.TrimSpace(*req.AuthzedProbeURL), s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	var updated DynamicACLPolicy
	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(policiesBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur DynamicACLPolicy
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		if cur.Version != *req.Version {
			return errVersionConflict
		}
		if req.PolicyName != nil && strings.TrimSpace(*req.PolicyName) != "" {
			cur.PolicyName = strings.TrimSpace(*req.PolicyName)
		}
		if req.SubjectGroup != nil && strings.TrimSpace(*req.SubjectGroup) != "" {
			cur.SubjectGroup = strings.TrimSpace(*req.SubjectGroup)
		}
		if req.Relation != nil && strings.TrimSpace(*req.Relation) != "" {
			cur.Relation = strings.TrimSpace(*req.Relation)
		}
		if len(normCIDRs) > 0 {
			cur.TargetCIDRs = normCIDRs
		}
		if req.ZedToken != nil && strings.TrimSpace(*req.ZedToken) != "" {
			cur.ZedToken = strings.TrimSpace(*req.ZedToken)
		}
		if req.Action != nil {
			cur.Action = *req.Action
		}
		if req.Tuples != nil {
			cur.Tuples = normTuples
		}
		if req.AuthzedProbeURL != nil {
			cur.AuthzedProbeURL = strings.TrimSpace(*req.AuthzedProbeURL)
		}
		now := s.now()
		cur.Version++
		cur.UpdatedBy = p.ActorID
		cur.UpdatedAt = now
		cur.CompiledRules = compileWireGuardRules(cur)
		s.signPolicy(&cur)
		buf, err := json.Marshal(cur)
		if err != nil {
			return err
		}
		if err := b.Put(key, buf); err != nil {
			return err
		}
		if err := s.appendAuditTx(tx, cur, "policy.updated", p.ActorID, now); err != nil {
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
	var deleted DynamicACLPolicy
	err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(policiesBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur DynamicACLPolicy
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		now := s.now()
		cur.SyncState = SyncStateRevoked
		cur.CompiledRules = nil
		cur.DeletedAt = &now
		cur.DeletedBy = p.ActorID
		cur.UpdatedAt = now
		cur.UpdatedBy = p.ActorID
		cur.Version++
		s.signPolicy(&cur)
		buf, err := json.Marshal(cur)
		if err != nil {
			return err
		}
		if err := b.Put(key, buf); err != nil {
			return err
		}
		if err := s.appendAuditTx(tx, cur, "policy.deleted", p.ActorID, now); err != nil {
			return err
		}
		deleted = cur
		return nil
	})
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	resp, _ := json.Marshal(map[string]any{"id": deleted.ID, "deleted": true, "version": deleted.Version})
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handleSync(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	pol, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}

	degraded := false
	fallbackCode := ""
	probeStatus := 0

	if pol.AuthzedProbeURL == "" {
		degraded = true
		fallbackCode = ErrCodeProviderUnavailable
	} else {
		probeReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, pol.AuthzedProbeURL, nil)
		if err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
		probeReq.Header.Set("X-Zed-Token", pol.ZedToken)
		probeReq.Header.Set("X-ACL-Snapshot-Digest", pol.SnapshotDigest)
		probeReq.Header.Set("X-ACL-Snapshot-Signature", pol.SnapshotSignature)

		resp, doErr := s.client.Do(r.Context(), p.TenantID, probeReq)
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
		var cur DynamicACLPolicy
		if json.Unmarshal(raw, &cur) != nil || cur.DeletedAt != nil {
			return nil
		}
		cur.DegradedFallbackUsed = degraded
		cur.LastProbeCode = fallbackCode
		cur.LastProbeAt = &now
		if degraded {
			cur.SyncState = SyncStateDegraded
			// Retain cached compiled signed ACL rules on degraded fallback.
		} else {
			cur.SyncState = SyncStateSynced
			cur.CompiledRules = compileWireGuardRules(cur)
		}
		cur.Version++
		cur.UpdatedAt = now
		cur.UpdatedBy = p.ActorID
		s.signPolicy(&cur)
		if buf, mErr := json.Marshal(cur); mErr == nil {
			_ = b.Put(key, buf)
			_ = s.appendAuditTx(tx, cur, "policy.synced", p.ActorID, now)
			pol = cur
		}
		return nil
	})

	out, _ := json.Marshal(syncResponse{
		PolicyID:             pol.ID,
		TenantID:             p.TenantID,
		SyncState:            pol.SyncState,
		DegradedFallbackUsed: degraded,
		FallbackCode:         fallbackCode,
		ProbeStatus:          probeStatus,
		CompiledRules:        pol.CompiledRules,
		SnapshotDigest:       pol.SnapshotDigest,
		SnapshotSignature:    pol.SnapshotSignature,
		Policy:               pol,
	})
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Service) appendAuditTx(tx *bbolt.Tx, pol DynamicACLPolicy, action, actorID string, now time.Time) error {
	b := tx.Bucket(auditBucket)
	if b == nil {
		return nil
	}
	auditID := fmt.Sprintf("aud-%d-%d", now.Unix(), s.seq.Add(1))
	rec := AuditRecord{
		ID:         auditID,
		TenantID:   pol.TenantID,
		PolicyID:   pol.ID,
		EventType:  CloudEventType,
		Action:     action,
		ActorID:    actorID,
		Version:    pol.Version,
		SnapDigest: pol.SnapshotDigest,
		OccurredAt: now,
	}
	buf, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return b.Put(compositeKey(pol.TenantID, auditID), buf)
}

func (s *Service) loadActive(tenantID, id string) (DynamicACLPolicy, error) {
	var pol DynamicACLPolicy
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

func (s *Service) signPolicy(pol *DynamicACLPolicy) {
	digest := computeSnapshotDigest(*pol)
	pol.SnapshotDigest = digest
	mac := hmac.New(sha256.New, s.hmacKey)
	_, _ = mac.Write([]byte(digest))
	pol.SnapshotSignature = hex.EncodeToString(mac.Sum(nil))
}

func computeSnapshotDigest(pol DynamicACLPolicy) string {
	cidrs := append([]string(nil), pol.TargetCIDRs...)
	sort.Strings(cidrs)
	ruleParts := make([]string, 0, len(pol.CompiledRules))
	for _, r := range pol.CompiledRules {
		ruleParts = append(ruleParts, fmt.Sprintf("%s:%s:%s:%s:%d:%s",
			r.SubjectGroup, r.Relation, r.CIDR, r.Action, r.Priority, r.ZedToken))
	}
	sort.Strings(ruleParts)
	canonical := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s|%d|%s",
		pol.TenantID, pol.ID, pol.SubjectGroup, pol.Relation,
		strings.Join(cidrs, ","), pol.ZedToken, pol.Action, pol.Version,
		strings.Join(ruleParts, ";"))
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

func compileWireGuardRules(pol DynamicACLPolicy) []WireGuardACLRule {
	rules := make([]WireGuardACLRule, 0, len(pol.TargetCIDRs)+len(pol.Tuples))
	basePrio := 100
	if pol.Action == ActionDeny {
		basePrio = 10
	}
	for i, cidr := range pol.TargetCIDRs {
		rules = append(rules, WireGuardACLRule{
			RuleID:       fmt.Sprintf("%s-p-%d", pol.ID, i+1),
			SubjectGroup: pol.SubjectGroup,
			Relation:     pol.Relation,
			CIDR:         cidr,
			Action:       pol.Action,
			Priority:     basePrio + i,
			ZedToken:     pol.ZedToken,
		})
	}
	for ti, tup := range pol.Tuples {
		prio := 200 + ti*10
		if tup.Action == ActionDeny {
			prio = 20 + ti
		}
		for ci, cidr := range tup.TargetCIDRs {
			rules = append(rules, WireGuardACLRule{
				RuleID:       fmt.Sprintf("%s-t%d-%d", pol.ID, ti+1, ci+1),
				SubjectGroup: tup.SubjectGroup,
				Relation:     tup.Relation,
				CIDR:         cidr,
				Action:       tup.Action,
				Priority:     prio + ci,
				ZedToken:     tup.ZedToken,
			})
		}
	}
	sort.Slice(rules, func(i, j int) bool {
		if rules[i].Priority != rules[j].Priority {
			return rules[i].Priority < rules[j].Priority
		}
		return rules[i].RuleID < rules[j].RuleID
	})
	return rules
}

func normalizeAndValidateCIDRs(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, errors.New("at least one target_cidr is required")
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		c := strings.TrimSpace(raw)
		if c == "" {
			continue
		}
		_, ipNet, err := net.ParseCIDR(c)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", c, err)
		}
		canon := ipNet.String()
		if _, ok := seen[canon]; !ok {
			seen[canon] = struct{}{}
			out = append(out, canon)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("at least one valid target_cidr is required")
	}
	sort.Strings(out)
	return out, nil
}

func normalizeTuples(in []RelationTuple) ([]RelationTuple, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make([]RelationTuple, 0, len(in))
	for _, tup := range in {
		sg := strings.TrimSpace(tup.SubjectGroup)
		rel := strings.TrimSpace(tup.Relation)
		zt := strings.TrimSpace(tup.ZedToken)
		act := strings.ToLower(strings.TrimSpace(tup.Action))
		if sg == "" || rel == "" || zt == "" {
			return nil, errors.New("tuple subject_group, relation, and zed_token are required")
		}
		if act != ActionAllow && act != ActionDeny {
			return nil, errors.New("tuple action must be allow or deny")
		}
		cidrs, err := normalizeAndValidateCIDRs(tup.TargetCIDRs)
		if err != nil {
			return nil, err
		}
		out = append(out, RelationTuple{
			SubjectGroup: sg,
			Relation:     rel,
			TargetCIDRs:  cidrs,
			ZedToken:     zt,
			Action:       act,
		})
	}
	return out, nil
}

func compositeKey(tenantID, id string) []byte {
	return []byte(tenantID + ":" + id)
}

func validateProbeURL(raw string, allowLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("authzed_probe_url must be a valid http or https URL")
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
