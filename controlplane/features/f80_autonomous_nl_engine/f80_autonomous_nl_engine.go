package f80_autonomous_nl_engine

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
	FeatureCode                = "R28-F80"
	CloudEventType             = "com.aether.r28.autonomous_nl_ai_execution.v1"
	CanonicalRoute             = "/api/v2/vipro_vpn/autonomous-nl-ai-execution"
	AliasRoute                 = "/api/v2/ai/autonomous-execution"
	ProviderCode               = "CORE80"
	ErrCodeProviderUnavailable = "CORE80_PROVIDER_UNAVAILABLE"

	maxBodyBytes = 1 << 20
)

var (
	workflowsBucket = []byte("f80_nl_workflows")
	ledgerBucket    = []byte("f80_nl_execution_ledger")
	readRoles       = []string{"admin", "operator", "viewer", "reader"}
	writeRoles      = []string{"admin", "operator"}
	validModes      = map[string]bool{
		"plan_only":           true,
		"approval_gated":      true,
		"policy_bounded_auto": true,
	}
)

var (
	errNotFound        = errors.New("autonomous nl workflow not found")
	errVersionConflict = errors.New("optimistic locking version conflict")
	errTombstoned      = errors.New("autonomous nl workflow is soft-deleted and cannot be resurrected")
	errBlastExceeded   = errors.New("affected_nodes exceeds workflow max_blast_radius")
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

type AutonomousNLWorkflow struct {
	ID                   string     `json:"id"`
	TenantID             string     `json:"tenant_id"`
	WorkflowName         string     `json:"workflow_name"`
	ExecutionMode        string     `json:"execution_mode"`
	MaxBlastRadius       int        `json:"max_blast_radius"`
	ExecutedRuns         int        `json:"executed_runs"`
	OrchestratorProbeURL string     `json:"orchestrator_probe_url,omitempty"`
	WorkflowDigest       string     `json:"workflow_digest"`
	WorkflowSignature    string     `json:"workflow_signature"`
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

type ExecutionLedgerEntry struct {
	EntryID       string    `json:"entry_id"`
	WorkflowID    string    `json:"workflow_id"`
	TenantID      string    `json:"tenant_id"`
	NLPromptHash  string    `json:"nl_prompt_sha256"`
	AffectedNodes int       `json:"affected_nodes"`
	ActorID       string    `json:"actor_id"`
	RecordedAt    time.Time `json:"recorded_at"`
}

type createWorkflowRequest struct {
	ID                   string `json:"id,omitempty"`
	WorkflowName         string `json:"workflow_name"`
	ExecutionMode        string `json:"execution_mode"`
	MaxBlastRadius       int    `json:"max_blast_radius"`
	OrchestratorProbeURL string `json:"orchestrator_probe_url,omitempty"`
}

type patchWorkflowRequest struct {
	Version              *int    `json:"version"`
	ExecutionMode        *string `json:"execution_mode,omitempty"`
	MaxBlastRadius       *int    `json:"max_blast_radius,omitempty"`
	OrchestratorProbeURL *string `json:"orchestrator_probe_url,omitempty"`
}

type executeWorkflowRequest struct {
	NLPrompt      string `json:"nl_prompt"`
	AffectedNodes int    `json:"affected_nodes"`
}

type probeResponse struct {
	WorkflowID           string               `json:"workflow_id"`
	TenantID             string               `json:"tenant_id"`
	DegradedFallbackUsed bool                 `json:"degraded_fallback_used"`
	FallbackCode         string               `json:"fallback_code,omitempty"`
	ProbeStatus          int                  `json:"probe_status,omitempty"`
	Workflow             AutonomousNLWorkflow `json:"workflow"`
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
		if _, err := tx.CreateBucketIfNotExists(workflowsBucket); err != nil {
			return err
		}
		_, err := tx.CreateBucketIfNotExists(ledgerBucket)
		return err
	}); err != nil {
		return nil, fmt.Errorf("f80: init buckets: %w", err)
	}
	idem := cfg.Idempotency
	if idem == nil {
		var err error
		idem, err = idempotency.NewStore(cfg.DB)
		if err != nil {
			return nil, fmt.Errorf("f80: init idempotency: %w", err)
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

func (s *Service) VerifyWorkflowSignature(wf AutonomousNLWorkflow) bool {
	digest := computeWorkflowDigest(wf)
	if subtle.ConstantTimeCompare([]byte(digest), []byte(wf.WorkflowDigest)) != 1 {
		return false
	}
	mac := hmac.New(sha256.New, s.hmacKey)
	_, _ = mac.Write([]byte(digest))
	expected := hex.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(expected), []byte(wf.WorkflowSignature)) == 1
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
	case len(parts) == 2 && parts[1] == "execute" && r.Method == http.MethodPost:
		s.handleExecute(w, r, p, parts[0])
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
		rec, found, err := s.idem.Lookup(p.TenantID, "f80:create", idemKey, rawBody)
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

	var req createWorkflowRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	req.WorkflowName = strings.TrimSpace(req.WorkflowName)
	req.ExecutionMode = strings.TrimSpace(req.ExecutionMode)
	if req.WorkflowName == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "workflow_name is required")
		return
	}
	if !validModes[req.ExecutionMode] {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_MODE", "execution_mode must be plan_only, approval_gated, or policy_bounded_auto")
		return
	}
	if req.MaxBlastRadius < 1 || req.MaxBlastRadius > 500 {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BLAST_RADIUS", "max_blast_radius must be between 1 and 500")
		return
	}
	if strings.TrimSpace(req.OrchestratorProbeURL) != "" {
		if err := validateProbeURL(strings.TrimSpace(req.OrchestratorProbeURL), s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	now := s.now()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("nle-%d-%d", now.Unix(), s.seq.Add(1))
	}
	wf := AutonomousNLWorkflow{
		ID:                   id,
		TenantID:             p.TenantID,
		WorkflowName:         req.WorkflowName,
		ExecutionMode:        req.ExecutionMode,
		MaxBlastRadius:       req.MaxBlastRadius,
		OrchestratorProbeURL: strings.TrimSpace(req.OrchestratorProbeURL),
		Version:              1,
		CreatedBy:            p.ActorID,
		UpdatedBy:            p.ActorID,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	s.signWorkflow(&wf)

	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(workflowsBucket)
		if raw := b.Get(key); raw != nil {
			var existing AutonomousNLWorkflow
			if json.Unmarshal(raw, &existing) == nil && existing.DeletedAt != nil {
				return errTombstoned
			}
			return errors.New("autonomous nl workflow already exists")
		}
		buf, err := json.Marshal(wf)
		if err != nil {
			return err
		}
		return b.Put(key, buf)
	})
	if err != nil {
		if errors.Is(err, errTombstoned) {
			auth.WriteJSONError(w, http.StatusConflict, "WORKFLOW_TOMBSTONED", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusConflict, "WORKFLOW_EXISTS", err.Error())
		return
	}

	respBytes, _ := json.Marshal(wf)
	if idemKey != "" {
		_ = s.idem.Save(p.TenantID, "f80:create", idemKey, rawBody, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) handleExecute(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	rawBody, err := readBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	var req executeWorkflowRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	req.NLPrompt = strings.TrimSpace(req.NLPrompt)
	if req.NLPrompt == "" || req.AffectedNodes < 0 {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_EXECUTE_REQUEST", "nl_prompt is required and affected_nodes must be non-negative")
		return
	}
	promptSum := sha256.Sum256([]byte(req.NLPrompt))

	var updated AutonomousNLWorkflow
	var entry ExecutionLedgerEntry
	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		wb := tx.Bucket(workflowsBucket)
		raw := wb.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur AutonomousNLWorkflow
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		if req.AffectedNodes > cur.MaxBlastRadius {
			return errBlastExceeded
		}
		now := s.now()
		entry = ExecutionLedgerEntry{
			EntryID:       fmt.Sprintf("nll-%d-%d", now.Unix(), s.seq.Add(1)),
			WorkflowID:    cur.ID,
			TenantID:      p.TenantID,
			NLPromptHash:  hex.EncodeToString(promptSum[:]),
			AffectedNodes: req.AffectedNodes,
			ActorID:       p.ActorID,
			RecordedAt:    now,
		}
		lb := tx.Bucket(ledgerBucket)
		ebuf, err := json.Marshal(entry)
		if err != nil {
			return err
		}
		if err := lb.Put([]byte(p.TenantID+":"+cur.ID+":"+entry.EntryID), ebuf); err != nil {
			return err
		}
		cur.ExecutedRuns++
		cur.Version++
		cur.UpdatedAt = now
		cur.UpdatedBy = p.ActorID
		s.signWorkflow(&cur)
		wbuf, err := json.Marshal(cur)
		if err != nil {
			return err
		}
		if err := wb.Put(key, wbuf); err != nil {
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
		if errors.Is(err, errBlastExceeded) {
			auth.WriteJSONError(w, http.StatusConflict, "BLAST_RADIUS_EXCEEDED", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", err.Error())
		return
	}
	resp, _ := json.Marshal(map[string]any{"workflow": updated, "ledger_entry": entry})
	writeRawJSON(w, http.StatusCreated, resp)
}

func (s *Service) handleList(w http.ResponseWriter, _ *http.Request, p auth.Principal) {
	items := make([]AutonomousNLWorkflow, 0)
	prefix := p.TenantID + ":"
	_ = s.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(workflowsBucket).ForEach(func(k, v []byte) error {
			if !strings.HasPrefix(string(k), prefix) {
				return nil
			}
			var wf AutonomousNLWorkflow
			if json.Unmarshal(v, &wf) == nil && wf.DeletedAt == nil {
				items = append(items, wf)
			}
			return nil
		})
	})
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	resp, _ := json.Marshal(map[string]any{"items": items, "count": len(items)})
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handleGet(w http.ResponseWriter, _ *http.Request, p auth.Principal, id string) {
	wf, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	resp, _ := json.Marshal(wf)
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handlePatch(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	rawBody, err := readBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	var req patchWorkflowRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	if req.Version == nil || *req.Version < 1 {
		auth.WriteJSONError(w, http.StatusBadRequest, "VERSION_REQUIRED", "positive version is required")
		return
	}
	if req.ExecutionMode != nil && !validModes[strings.TrimSpace(*req.ExecutionMode)] {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_MODE", "invalid execution_mode")
		return
	}
	if req.MaxBlastRadius != nil && (*req.MaxBlastRadius < 1 || *req.MaxBlastRadius > 500) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BLAST_RADIUS", "max_blast_radius must be between 1 and 500")
		return
	}
	if req.OrchestratorProbeURL != nil && strings.TrimSpace(*req.OrchestratorProbeURL) != "" {
		if err := validateProbeURL(strings.TrimSpace(*req.OrchestratorProbeURL), s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	var updated AutonomousNLWorkflow
	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(workflowsBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur AutonomousNLWorkflow
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		if cur.Version != *req.Version {
			return errVersionConflict
		}
		if req.ExecutionMode != nil {
			cur.ExecutionMode = strings.TrimSpace(*req.ExecutionMode)
		}
		if req.MaxBlastRadius != nil {
			cur.MaxBlastRadius = *req.MaxBlastRadius
		}
		if req.OrchestratorProbeURL != nil {
			cur.OrchestratorProbeURL = strings.TrimSpace(*req.OrchestratorProbeURL)
		}
		cur.Version++
		cur.UpdatedBy = p.ActorID
		cur.UpdatedAt = s.now()
		s.signWorkflow(&cur)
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
		b := tx.Bucket(workflowsBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur AutonomousNLWorkflow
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

func (s *Service) handleProbe(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	wf, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	degraded := false
	fallbackCode := ""
	probeStatus := 0

	if wf.OrchestratorProbeURL == "" {
		degraded = true
		fallbackCode = ErrCodeProviderUnavailable
	} else {
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, wf.OrchestratorProbeURL, nil)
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
		b := tx.Bucket(workflowsBucket)
		raw := b.Get(key)
		if raw == nil {
			return nil
		}
		var cur AutonomousNLWorkflow
		if json.Unmarshal(raw, &cur) != nil || cur.DeletedAt != nil {
			return nil
		}
		cur.DegradedFallbackUsed = degraded
		cur.LastProbeCode = fallbackCode
		cur.LastProbeAt = &now
		cur.Version++
		cur.UpdatedAt = now
		cur.UpdatedBy = p.ActorID
		s.signWorkflow(&cur)
		if buf, mErr := json.Marshal(cur); mErr == nil {
			_ = b.Put(key, buf)
			wf = cur
		}
		return nil
	})

	out, _ := json.Marshal(probeResponse{
		WorkflowID:           wf.ID,
		TenantID:             p.TenantID,
		DegradedFallbackUsed: degraded,
		FallbackCode:         fallbackCode,
		ProbeStatus:          probeStatus,
		Workflow:             wf,
	})
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Service) loadActive(tenantID, id string) (AutonomousNLWorkflow, error) {
	var wf AutonomousNLWorkflow
	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(workflowsBucket).Get(compositeKey(tenantID, id))
		if raw == nil {
			return errNotFound
		}
		if err := json.Unmarshal(raw, &wf); err != nil {
			return err
		}
		if wf.DeletedAt != nil {
			return errNotFound
		}
		return nil
	})
	return wf, err
}

func (s *Service) signWorkflow(wf *AutonomousNLWorkflow) {
	digest := computeWorkflowDigest(*wf)
	wf.WorkflowDigest = digest
	mac := hmac.New(sha256.New, s.hmacKey)
	_, _ = mac.Write([]byte(digest))
	wf.WorkflowSignature = hex.EncodeToString(mac.Sum(nil))
}

func computeWorkflowDigest(wf AutonomousNLWorkflow) string {
	canonical := fmt.Sprintf("%s|%s|%s|%s|%d|%d|%d",
		wf.TenantID, wf.ID, wf.WorkflowName, wf.ExecutionMode, wf.MaxBlastRadius, wf.ExecutedRuns, wf.Version)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

func compositeKey(tenantID, id string) []byte {
	return []byte(tenantID + ":" + id)
}

func validateProbeURL(raw string, allowLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("orchestrator_probe_url must be a valid http or https URL")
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
