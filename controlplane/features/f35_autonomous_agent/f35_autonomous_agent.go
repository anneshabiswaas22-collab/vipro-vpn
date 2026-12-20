package f35_autonomous_agent

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"go.etcd.io/bbolt"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/resilienthttp"
)

const (
	// CanonicalRoute is the primary REST path for R28-F35.
	CanonicalRoute = "/api/v2/vipro_vpn/self-optimizing-autonomous-domain-agent-v2"
	// AliasRoute is the secondary shorthand REST path for R28-F35.
	AliasRoute = "/api/v2/ai/autonomous-v2"

	// CloudEventType identifies emitted run lifecycle events for R28-F35.
	CloudEventType = "com.aether.r28.self_optimizing_autonomous_domain_agent_v2.v1"

	// ContractVersion identifies the internal contract.
	ContractVersion = "internal.core.v1"

	// FallbackCodeUnavailable is returned when the remote sandbox/LLM provider is unavailable.
	FallbackCodeUnavailable = "CORE35_PROVIDER_UNAVAILABLE"

	// MinMaxSteps and MaxMaxSteps bound the ReAct/plan-execute state graph.
	MinMaxSteps = 1
	MaxMaxSteps = 25

	idempotencyScopeCreate = "f35.autonomous_agent.create"
	maxRequestBodyBytes    = 1 << 20 // 1 MiB
)

var (
	runsBucket        = []byte("f35_autonomous_agent_runs")
	checkpointsBucket = []byte("f35_agent_step_checkpoints")

	// AllowedReadRoles can list and inspect runs inside their tenant.
	AllowedReadRoles = []string{"admin", "operator", "viewer", "agent_runner"}
	// AllowedWriteRoles can create, checkpoint/transition, and soft-delete runs.
	AllowedWriteRoles = []string{"admin", "operator", "agent_runner"}

	// GlobalKnownTools restricts allowed_tools to vetted domain-safe capabilities.
	GlobalKnownTools = map[string]struct{}{
		"topology.inspect":    {},
		"route.score":         {},
		"latency.probe":       {},
		"tunnel.health":       {},
		"policy.simulate":     {},
		"capacity.forecast":   {},
		"telemetry.summarize": {},
		"remediation.propose": {},
	}

	validStates = map[string]struct{}{
		StatePlanned:            {},
		StateRunning:            {},
		StateAwaitingCheckpoint: {},
		StateCompleted:          {},
		StateFailed:             {},
		StateCancelled:          {},
		StateDeleted:            {},
	}

	validPhases = map[string]struct{}{
		"PLAN":     {},
		"THOUGHT":  {},
		"ACT":      {},
		"OBSERVE":  {},
		"OPTIMIZE": {},
		"FINISH":   {},
	}

	allowedTransitions = map[string]map[string]struct{}{
		StatePlanned: {
			StateRunning:            {},
			StateAwaitingCheckpoint: {},
			StateCancelled:          {},
			StateFailed:             {},
		},
		StateRunning: {
			StateAwaitingCheckpoint: {},
			StateCompleted:          {},
			StateCancelled:          {},
			StateFailed:             {},
		},
		StateAwaitingCheckpoint: {
			StateRunning:   {},
			StateCompleted: {},
			StateCancelled: {},
			StateFailed:    {},
		},
		StateCompleted: {},
		StateFailed:    {},
		StateCancelled: {},
		StateDeleted:   {},
	}
)

const (
	StatePlanned            = "PLANNED"
	StateRunning            = "RUNNING"
	StateAwaitingCheckpoint = "AWAITING_CHECKPOINT"
	StateCompleted          = "COMPLETED"
	StateFailed             = "FAILED"
	StateCancelled          = "CANCELLED"
	StateDeleted            = "DELETED"
)

// Config configures the F35 autonomous agent service.
type Config struct {
	SigningKey           []byte
	ProviderEndpoint     string
	RateLimitPerSec      float64
	RateLimitBurst       int
	AllowLoopbackForTest bool
	HTTPClient           *resilienthttp.Client
	Limiter              *ratelimit.Limiter
	IdempotencyStore     *idempotency.Store
}

// Service implements R28-F35 bounded autonomous domain agent runs with bbolt persistence.
type Service struct {
	db               *bbolt.DB
	signingKey       []byte
	providerEndpoint string
	httpClient       *resilienthttp.Client
	limiter          *ratelimit.Limiter
	idem             *idempotency.Store
}

// StepCheckpoint records a deterministic hashed state transition inside a run.
type StepCheckpoint struct {
	ID                   string    `json:"id"`
	RunID                string    `json:"run_id"`
	TenantID             string    `json:"tenant_id"`
	StepIndex            int       `json:"step_index"`
	Phase                string    `json:"phase"`
	ToolName             string    `json:"tool_name,omitempty"`
	InputDigest          string    `json:"input_digest"`
	OutputSummary        string    `json:"output_summary"`
	PrevTraceDigest      string    `json:"prev_trace_digest"`
	StepTraceDigest      string    `json:"step_trace_digest"`
	CheckpointSignature  string    `json:"checkpoint_signature"`
	DegradedFallbackUsed bool      `json:"degraded_fallback_used"`
	CreatedAt            time.Time `json:"created_at"`
}

// AgentRun represents a tenant-scoped bounded autonomous agent execution.
type AgentRun struct {
	ID                   string           `json:"id"`
	TenantID             string           `json:"tenant_id"`
	ActorID              string           `json:"actor_id"`
	Goal                 string           `json:"goal"`
	Domain               string           `json:"domain"`
	State                string           `json:"state"`
	MaxSteps             int              `json:"max_steps"`
	StepCount            int              `json:"step_count"`
	AllowedTools         []string         `json:"allowed_tools"`
	PlanSummary          string           `json:"plan_summary"`
	SandboxEndpoint      string           `json:"sandbox_endpoint,omitempty"`
	TraceDigest          string           `json:"trace_digest"`
	ReceiptSignature     string           `json:"receipt_signature"`
	CloudEventType       string           `json:"cloudevent_type"`
	ContractVersion      string           `json:"contract_version"`
	DegradedFallbackUsed bool             `json:"degraded_fallback_used"`
	FallbackCode         string           `json:"fallback_code,omitempty"`
	Version              int              `json:"version"`
	Checkpoints          []StepCheckpoint `json:"checkpoints,omitempty"`
	CreatedAt            time.Time        `json:"created_at"`
	UpdatedAt            time.Time        `json:"updated_at"`
	DeletedAt            *time.Time       `json:"deleted_at,omitempty"`
}

// CreateRunRequest starts a new bounded agent run.
type CreateRunRequest struct {
	Goal            string   `json:"goal"`
	Domain          string   `json:"domain,omitempty"`
	MaxSteps        int      `json:"max_steps"`
	AllowedTools    []string `json:"allowed_tools"`
	SandboxEndpoint string   `json:"sandbox_endpoint,omitempty"`
	RequestedTools  []string `json:"requested_tools,omitempty"`
}

// CheckpointInput defines a single step checkpoint appended during PATCH.
type CheckpointInput struct {
	Phase         string `json:"phase"`
	ToolName      string `json:"tool_name,omitempty"`
	Input         string `json:"input"`
	OutputSummary string `json:"output_summary"`
}

// PatchRunRequest updates a run's state and/or appends a deterministic step checkpoint.
type PatchRunRequest struct {
	Version    int              `json:"version"`
	NextState  string           `json:"next_state,omitempty"`
	Checkpoint *CheckpointInput `json:"checkpoint,omitempty"`
}

// ListRunsResponse wraps a tenant's active runs.
type ListRunsResponse struct {
	Items []AgentRun `json:"items"`
	Count int        `json:"count"`
}

// NewService constructs a Service backed by the supplied bbolt database.
func NewService(db *bbolt.DB, cfg Config) (*Service, error) {
	if db == nil {
		return nil, errors.New("bbolt db is required")
	}
	if len(cfg.SigningKey) < 32 {
		return nil, errors.New("signing key must be at least 32 bytes")
	}
	keyCopy := make([]byte, len(cfg.SigningKey))
	copy(keyCopy, cfg.SigningKey)

	if err := db.Update(func(tx *bbolt.Tx) error {
		if _, err := tx.CreateBucketIfNotExists(runsBucket); err != nil {
			return err
		}
		if _, err := tx.CreateBucketIfNotExists(checkpointsBucket); err != nil {
			return err
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("init f35 buckets: %w", err)
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = resilienthttp.NewClient(resilienthttp.Config{
			ProviderCode:         "CORE35",
			ConnectTimeout:       1500 * time.Millisecond,
			RequestTimeout:       5 * time.Second,
			MaxRetries:           3,
			FailureLimit:         5,
			Window:               30 * time.Second,
			BaseBackoff:          40 * time.Millisecond,
			AllowLoopbackForTest: cfg.AllowLoopbackForTest,
		})
	}

	limiter := cfg.Limiter
	if limiter == nil {
		rate := cfg.RateLimitPerSec
		if rate <= 0 {
			rate = 10
		}
		burst := cfg.RateLimitBurst
		if burst <= 0 {
			burst = 20
		}
		limiter = ratelimit.NewLimiter(rate, burst)
	}

	idem := cfg.IdempotencyStore
	if idem == nil {
		var ierr error
		idem, ierr = idempotency.NewStore(db)
		if ierr != nil {
			return nil, fmt.Errorf("f35: init idempotency: %w", ierr)
		}
	}

	return &Service{
		db:               db,
		signingKey:       keyCopy,
		providerEndpoint: strings.TrimSpace(cfg.ProviderEndpoint),
		httpClient:       httpClient,
		limiter:          limiter,
		idem:             idem,
	}, nil
}

// RegisterRoutes mounts both the canonical route and alias on mux protected by guard.
func (s *Service) RegisterRoutes(mux *http.ServeMux, guard *auth.Guard) {
	readHandler := guard.Middleware(AllowedReadRoles, http.HandlerFunc(s.handleDispatch))
	writeHandler := guard.Middleware(AllowedWriteRoles, http.HandlerFunc(s.handleDispatch))

	dispatch := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			readHandler.ServeHTTP(w, r)
		default:
			writeHandler.ServeHTTP(w, r)
		}
	})

	for _, base := range []string{CanonicalRoute, AliasRoute} {
		mux.Handle(base, dispatch)
		mux.Handle(base+"/", dispatch)
	}
}

func (s *Service) handleDispatch(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")

	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok || strings.TrimSpace(principal.TenantID) == "" || strings.TrimSpace(principal.ActorID) == "" {
		auth.WriteJSONError(w, http.StatusUnauthorized, "AUTH_REQUIRED", "authenticated principal required")
		return
	}

	if allowed, retryAfter := s.limiter.Allow(principal.TenantID); !allowed {
		if retryAfter > 0 {
			secs := int(retryAfter.Round(time.Second).Seconds())
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", fmt.Sprintf("%d", secs))
		}
		auth.WriteJSONError(w, http.StatusTooManyRequests, "RATE_LIMITED", "tenant rate limit exceeded")
		return
	}

	id, validPath := extractRunID(r.URL.Path)
	if !validPath {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "route not found")
		return
	}

	switch r.Method {
	case http.MethodPost:
		if id != "" {
			auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "POST is only supported on collection route")
			return
		}
		s.handleCreate(w, r, principal)
	case http.MethodGet:
		if id == "" {
			s.handleList(w, principal)
			return
		}
		s.handleGet(w, principal, id)
	case http.MethodPatch:
		if id == "" {
			auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "PATCH requires a run id")
			return
		}
		s.handlePatch(w, r, principal, id)
	case http.MethodDelete:
		if id == "" {
			auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "DELETE requires a run id")
			return
		}
		s.handleDelete(w, principal, id)
	default:
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "unsupported HTTP method")
	}
}

func extractRunID(path string) (string, bool) {
	for _, base := range []string{CanonicalRoute, AliasRoute} {
		if path == base || path == base+"/" {
			return "", true
		}
		prefix := base + "/"
		if strings.HasPrefix(path, prefix) {
			rest := strings.TrimPrefix(path, prefix)
			rest = strings.TrimSuffix(rest, "/")
			if rest == "" {
				return "", true
			}
			if strings.Contains(rest, "/") {
				return "", false
			}
			return rest, true
		}
	}
	return "", false
}

func (s *Service) handleCreate(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	rawBody, err := readLimitedBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}

	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idemKey != "" {
		rec, found, lookupErr := s.idem.Lookup(p.TenantID, idempotencyScopeCreate, idemKey, rawBody)
		if lookupErr != nil {
			auth.WriteJSONError(w, http.StatusConflict, "IDEMPOTENCY_CONFLICT", "idempotency key reused with different payload")
			return
		}
		if found {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Idempotency-Replay", "true")
			w.WriteHeader(rec.StatusCode)
			_, _ = w.Write(rec.ResponseBody)
			return
		}
	}

	var req CreateRunRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON request body")
		return
	}

	req.Goal = strings.TrimSpace(req.Goal)
	if req.Goal == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_GOAL", "goal is required")
		return
	}
	if req.MaxSteps < MinMaxSteps || req.MaxSteps > MaxMaxSteps {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_MAX_STEPS", "max_steps must be between 1 and 25")
		return
	}

	allowedTools, err := validateAllowedTools(req.AllowedTools)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_TOOL_ALLOWLIST", err.Error())
		return
	}
	if err := enforceToolAllowlist(allowedTools, req.RequestedTools); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "TOOL_NOT_ALLOWED", err.Error())
		return
	}

	domain := strings.TrimSpace(req.Domain)
	if domain == "" {
		domain = "vipro_vpn"
	}

	endpoint := strings.TrimSpace(req.SandboxEndpoint)
	if endpoint == "" {
		endpoint = s.providerEndpoint
	}

	planSummary, degraded, fallbackCode := s.generatePlan(r.Context(), p.TenantID, endpoint, req.Goal, domain, req.MaxSteps, allowedTools)

	now := time.Now().UTC()
	runID, err := newID("run")
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "ID_GEN_FAILED", "failed to generate run id")
		return
	}

	rootDigest := crypto.SHA256Hex([]byte(fmt.Sprintf("%s|%s|%s|%d|%s|%s",
		runID, p.TenantID, req.Goal, req.MaxSteps, strings.Join(allowedTools, ","), planSummary)))

	run := AgentRun{
		ID:                   runID,
		TenantID:             p.TenantID,
		ActorID:              p.ActorID,
		Goal:                 req.Goal,
		Domain:               domain,
		State:                StatePlanned,
		MaxSteps:             req.MaxSteps,
		StepCount:            0,
		AllowedTools:         allowedTools,
		PlanSummary:          planSummary,
		SandboxEndpoint:      endpoint,
		TraceDigest:          rootDigest,
		CloudEventType:       CloudEventType,
		ContractVersion:      ContractVersion,
		DegradedFallbackUsed: degraded,
		FallbackCode:         fallbackCode,
		Version:              1,
		Checkpoints:          []StepCheckpoint{},
		CreatedAt:            now,
		UpdatedAt:            now,
	}

	sig, err := s.signRunReceipt(&run)
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "SIGN_FAILED", "failed to sign run receipt")
		return
	}
	run.ReceiptSignature = sig

	if err := s.saveRun(&run); err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "PERSIST_FAILED", "failed to persist agent run")
		return
	}

	respBytes, err := json.Marshal(run)
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "ENCODE_FAILED", "failed to encode response")
		return
	}

	if idemKey != "" {
		_ = s.idem.Save(p.TenantID, idempotencyScopeCreate, idemKey, rawBody, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}

	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) handleList(w http.ResponseWriter, p auth.Principal) {
	items := make([]AgentRun, 0)
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(runsBucket)
		if b == nil {
			return nil
		}
		prefix := []byte(p.TenantID + "/")
		c := b.Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var run AgentRun
			if err := json.Unmarshal(v, &run); err != nil {
				return err
			}
			if run.DeletedAt != nil || run.State == StateDeleted {
				continue
			}
			items = append(items, run)
		}
		return nil
	})
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "LIST_FAILED", "failed to list agent runs")
		return
	}

	sort.Slice(items, func(i, j int) bool {
		return items[i].CreatedAt.After(items[j].CreatedAt)
	})
	writeJSON(w, http.StatusOK, ListRunsResponse{Items: items, Count: len(items)})
}

func (s *Service) handleGet(w http.ResponseWriter, p auth.Principal, runID string) {
	run, checkpoints, found, err := s.loadRunWithCheckpoints(p.TenantID, runID)
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "READ_FAILED", "failed to load agent run")
		return
	}
	if !found || run.DeletedAt != nil || run.State == StateDeleted {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "agent run not found")
		return
	}
	run.Checkpoints = checkpoints
	writeJSON(w, http.StatusOK, run)
}

func (s *Service) handlePatch(w http.ResponseWriter, r *http.Request, p auth.Principal, runID string) {
	rawBody, err := readLimitedBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}

	var req PatchRunRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON request body")
		return
	}
	if req.Version < 1 {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_VERSION", "version must be >= 1 for optimistic locking")
		return
	}
	if req.NextState == "" && req.Checkpoint == nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "EMPTY_PATCH", "next_state or checkpoint is required")
		return
	}

	var updatedRun AgentRun
	var statusCode int
	var errCode, errMsg string

	txErr := s.db.Update(func(tx *bbolt.Tx) error {
		rb := tx.Bucket(runsBucket)
		cb := tx.Bucket(checkpointsBucket)
		key := runKey(p.TenantID, runID)
		val := rb.Get(key)
		if val == nil {
			statusCode, errCode, errMsg = http.StatusNotFound, "NOT_FOUND", "agent run not found"
			return nil
		}

		var run AgentRun
		if err := json.Unmarshal(val, &run); err != nil {
			return err
		}
		if run.DeletedAt != nil || run.State == StateDeleted {
			statusCode, errCode, errMsg = http.StatusNotFound, "NOT_FOUND", "agent run not found"
			return nil
		}
		if run.Version != req.Version {
			statusCode, errCode, errMsg = http.StatusConflict, "VERSION_CONFLICT", "optimistic lock version mismatch"
			return nil
		}

		if req.NextState != "" {
			next := strings.ToUpper(strings.TrimSpace(req.NextState))
			if _, ok := validStates[next]; !ok || next == StateDeleted {
				statusCode, errCode, errMsg = http.StatusBadRequest, "INVALID_STATE", "unsupported target state"
				return nil
			}
			if next != run.State {
				allowed := allowedTransitions[run.State]
				if _, ok := allowed[next]; !ok {
					statusCode, errCode, errMsg = http.StatusConflict, "INVALID_TRANSITION", fmt.Sprintf("cannot transition from %s to %s", run.State, next)
					return nil
				}
				run.State = next
			}
		}

		now := time.Now().UTC()
		if req.Checkpoint != nil {
			if run.StepCount >= run.MaxSteps {
				statusCode, errCode, errMsg = http.StatusBadRequest, "MAX_STEPS_EXCEEDED", "run has already reached max_steps bound"
				return nil
			}
			phase := strings.ToUpper(strings.TrimSpace(req.Checkpoint.Phase))
			if _, ok := validPhases[phase]; !ok {
				statusCode, errCode, errMsg = http.StatusBadRequest, "INVALID_PHASE", "unsupported checkpoint phase"
				return nil
			}
			toolName := strings.TrimSpace(req.Checkpoint.ToolName)
			if toolName != "" {
				if err := enforceToolAllowlist(run.AllowedTools, []string{toolName}); err != nil {
					statusCode, errCode, errMsg = http.StatusBadRequest, "TOOL_NOT_ALLOWED", err.Error()
					return nil
				}
			}

			cpID, err := newID("cp")
			if err != nil {
				return err
			}
			nextIdx := run.StepCount + 1
			inputDigest := crypto.SHA256Hex([]byte(req.Checkpoint.Input))
			prevDigest := run.TraceDigest
			stepDigest := crypto.SHA256Hex([]byte(fmt.Sprintf("%s|%d|%s|%s|%s|%s",
				prevDigest, nextIdx, phase, toolName, inputDigest, req.Checkpoint.OutputSummary)))

			cpSig, err := crypto.SignHMACSHA256(s.signingKey, []byte(fmt.Sprintf("%s|%s|%d|%s",
				p.TenantID, run.ID, nextIdx, stepDigest)))
			if err != nil {
				return err
			}

			cp := StepCheckpoint{
				ID:                   cpID,
				RunID:                run.ID,
				TenantID:             p.TenantID,
				StepIndex:            nextIdx,
				Phase:                phase,
				ToolName:             toolName,
				InputDigest:          inputDigest,
				OutputSummary:        req.Checkpoint.OutputSummary,
				PrevTraceDigest:      prevDigest,
				StepTraceDigest:      stepDigest,
				CheckpointSignature:  cpSig,
				DegradedFallbackUsed: run.DegradedFallbackUsed,
				CreatedAt:            now,
			}

			cpBytes, err := json.Marshal(cp)
			if err != nil {
				return err
			}
			if err := cb.Put(checkpointKey(p.TenantID, run.ID, nextIdx), cpBytes); err != nil {
				return err
			}

			run.StepCount = nextIdx
			run.TraceDigest = stepDigest
			if run.State == StatePlanned && req.NextState == "" {
				run.State = StateRunning
			}
		}

		run.Version++
		run.UpdatedAt = now
		sig, err := s.signRunReceipt(&run)
		if err != nil {
			return err
		}
		run.ReceiptSignature = sig

		out, err := json.Marshal(run)
		if err != nil {
			return err
		}
		if err := rb.Put(key, out); err != nil {
			return err
		}

		cps, err := readCheckpointsTx(cb, p.TenantID, run.ID)
		if err != nil {
			return err
		}
		run.Checkpoints = cps
		updatedRun = run
		statusCode = http.StatusOK
		return nil
	})
	if txErr != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "PATCH_FAILED", "failed to update agent run")
		return
	}
	if statusCode != http.StatusOK {
		auth.WriteJSONError(w, statusCode, errCode, errMsg)
		return
	}
	writeJSON(w, http.StatusOK, updatedRun)
}

func (s *Service) handleDelete(w http.ResponseWriter, p auth.Principal, runID string) {
	var statusCode int
	var errCode, errMsg string

	txErr := s.db.Update(func(tx *bbolt.Tx) error {
		rb := tx.Bucket(runsBucket)
		key := runKey(p.TenantID, runID)
		val := rb.Get(key)
		if val == nil {
			statusCode, errCode, errMsg = http.StatusNotFound, "NOT_FOUND", "agent run not found"
			return nil
		}

		var run AgentRun
		if err := json.Unmarshal(val, &run); err != nil {
			return err
		}
		if run.DeletedAt != nil || run.State == StateDeleted {
			statusCode, errCode, errMsg = http.StatusNotFound, "NOT_FOUND", "agent run already deleted"
			return nil
		}

		now := time.Now().UTC()
		run.DeletedAt = &now
		run.State = StateDeleted
		run.Version++
		run.UpdatedAt = now
		sig, err := s.signRunReceipt(&run)
		if err != nil {
			return err
		}
		run.ReceiptSignature = sig

		out, err := json.Marshal(run)
		if err != nil {
			return err
		}
		if err := rb.Put(key, out); err != nil {
			return err
		}
		statusCode = http.StatusNoContent
		return nil
	})
	if txErr != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "DELETE_FAILED", "failed to delete agent run")
		return
	}
	if statusCode != http.StatusNoContent {
		auth.WriteJSONError(w, statusCode, errCode, errMsg)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// VerifyRunReceipt verifies the HMAC-SHA256 signature on an AgentRun receipt.
func (s *Service) VerifyRunReceipt(run *AgentRun) bool {
	if run == nil || run.ReceiptSignature == "" {
		return false
	}
	return crypto.VerifyHMACSHA256(s.signingKey, canonicalReceiptPayload(run), run.ReceiptSignature)
}

func (s *Service) signRunReceipt(run *AgentRun) (string, error) {
	return crypto.SignHMACSHA256(s.signingKey, canonicalReceiptPayload(run))
}

func canonicalReceiptPayload(run *AgentRun) []byte {
	return []byte(fmt.Sprintf("%s|%s|%s|%s|%s|%d|%d|%s|%d",
		CloudEventType,
		run.ID,
		run.TenantID,
		run.ActorID,
		run.State,
		run.MaxSteps,
		run.StepCount,
		run.TraceDigest,
		run.Version,
	))
}

func (s *Service) generatePlan(ctx context.Context, tenantID, endpoint, goal, domain string, maxSteps int, allowedTools []string) (string, bool, string) {
	if endpoint == "" {
		return buildHeuristicPlan(goal, domain, maxSteps, allowedTools), true, FallbackCodeUnavailable
	}

	payload, err := json.Marshal(map[string]any{
		"goal":          goal,
		"domain":        domain,
		"max_steps":     maxSteps,
		"allowed_tools": allowedTools,
		"contract":      ContractVersion,
	})
	if err != nil {
		return buildHeuristicPlan(goal, domain, maxSteps, allowedTools), true, FallbackCodeUnavailable
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return buildHeuristicPlan(goal, domain, maxSteps, allowedTools), true, FallbackCodeUnavailable
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.httpClient.Do(ctx, tenantID, req)
	if err != nil || resp == nil {
		return buildHeuristicPlan(goal, domain, maxSteps, allowedTools), true, FallbackCodeUnavailable
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return buildHeuristicPlan(goal, domain, maxSteps, allowedTools), true, FallbackCodeUnavailable
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return buildHeuristicPlan(goal, domain, maxSteps, allowedTools), true, FallbackCodeUnavailable
	}

	var parsed struct {
		PlanSummary string `json:"plan_summary"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil || strings.TrimSpace(parsed.PlanSummary) == "" {
		return buildHeuristicPlan(goal, domain, maxSteps, allowedTools), true, FallbackCodeUnavailable
	}
	return strings.TrimSpace(parsed.PlanSummary), false, ""
}

func buildHeuristicPlan(goal, domain string, maxSteps int, allowedTools []string) string {
	return fmt.Sprintf("heuristic-plan[domain=%s,max_steps=%d,tools=%s]: %s",
		domain, maxSteps, strings.Join(allowedTools, ","), goal)
}

func validateAllowedTools(tools []string) ([]string, error) {
	if len(tools) == 0 {
		return nil, errors.New("allowed_tools must contain at least one approved tool")
	}
	seen := make(map[string]struct{}, len(tools))
	out := make([]string, 0, len(tools))
	for _, raw := range tools {
		tool := strings.TrimSpace(raw)
		if tool == "" {
			return nil, errors.New("allowed_tools cannot contain empty entries")
		}
		if _, ok := GlobalKnownTools[tool]; !ok {
			return nil, fmt.Errorf("tool %q is not in approved domain registry", tool)
		}
		if _, dup := seen[tool]; dup {
			continue
		}
		seen[tool] = struct{}{}
		out = append(out, tool)
	}
	sort.Strings(out)
	return out, nil
}

func enforceToolAllowlist(allowed, requested []string) error {
	if len(requested) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(allowed))
	for _, t := range allowed {
		set[t] = struct{}{}
	}
	for _, raw := range requested {
		tool := strings.TrimSpace(raw)
		if _, ok := set[tool]; !ok {
			return fmt.Errorf("tool %q is not permitted by run allowed_tools", tool)
		}
	}
	return nil
}

func (s *Service) saveRun(run *AgentRun) error {
	data, err := json.Marshal(run)
	if err != nil {
		return err
	}
	return s.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(runsBucket).Put(runKey(run.TenantID, run.ID), data)
	})
}

func (s *Service) loadRunWithCheckpoints(tenantID, runID string) (AgentRun, []StepCheckpoint, bool, error) {
	var run AgentRun
	var cps []StepCheckpoint
	var found bool
	err := s.db.View(func(tx *bbolt.Tx) error {
		rb := tx.Bucket(runsBucket)
		if rb == nil {
			return nil
		}
		val := rb.Get(runKey(tenantID, runID))
		if val == nil {
			return nil
		}
		if err := json.Unmarshal(val, &run); err != nil {
			return err
		}
		found = true
		cb := tx.Bucket(checkpointsBucket)
		if cb != nil {
			var cpErr error
			cps, cpErr = readCheckpointsTx(cb, tenantID, runID)
			if cpErr != nil {
				return cpErr
			}
		}
		return nil
	})
	return run, cps, found, err
}

func readCheckpointsTx(cb *bbolt.Bucket, tenantID, runID string) ([]StepCheckpoint, error) {
	prefix := []byte(fmt.Sprintf("%s/%s/", tenantID, runID))
	cps := make([]StepCheckpoint, 0)
	c := cb.Cursor()
	for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
		var cp StepCheckpoint
		if err := json.Unmarshal(v, &cp); err != nil {
			return nil, err
		}
		cps = append(cps, cp)
	}
	sort.Slice(cps, func(i, j int) bool {
		return cps[i].StepIndex < cps[j].StepIndex
	})
	return cps, nil
}

func runKey(tenantID, runID string) []byte {
	return []byte(tenantID + "/" + runID)
}

func checkpointKey(tenantID, runID string, stepIndex int) []byte {
	return []byte(fmt.Sprintf("%s/%s/%03d", tenantID, runID, stepIndex))
}

func readLimitedBody(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, errors.New("request body is required")
	}
	defer r.Body.Close()
	data, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes+1))
	if err != nil {
		return nil, errors.New("failed to read request body")
	}
	if len(data) > maxRequestBodyBytes {
		return nil, errors.New("request body exceeds limit")
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("request body is empty")
	}
	return data, nil
}

func newID(prefix string) (string, error) {
	var b [12]byte
	if _, err := cryptorand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + "_" + hex.EncodeToString(b[:]), nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "ENCODE_FAILED", "failed to encode response")
		return
	}
	writeRawJSON(w, status, data)
}

func writeRawJSON(w http.ResponseWriter, status int, data []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}
