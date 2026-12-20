// Package f13cloudevents implements R28-F13: R03 CloudEvents & Durable Workflow Bridge.
package f13cloudevents

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	vcrypto "github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/resilienthttp"
	bolt "go.etcd.io/bbolt"
)

const (
	outboxBucket            = "vipro_vpn_cloudevents_outbox_f13"
	CanonicalRoute          = "/api/v2/vipro_vpn/r03-cloudevents-durable-workflow-bridge"
	AliasRoute              = "/api/v2/vipro_vpn/f13/cloudevents-outbox"
	CloudEventType          = "com.aether.r28.r03_cloudevents_durable_workflow_bridge.v1"
	ProviderUnavailableCode = "OWN05_PROVIDER_UNAVAILABLE"

	StatusPending    = "pending"
	StatusDispatched = "dispatched"
	StatusDegraded   = "degraded"
	StatusDLQ        = "dlq"
)

var (
	ErrNotFound        = errors.New("f13: outbox record not found")
	ErrVersionConflict = errors.New("f13: optimistic lock version conflict")
	ErrAlreadyDeleted  = errors.New("f13: outbox record soft-deleted and cannot be resurrected")
	ErrWorkflowCycle   = errors.New("f13: workflow DAG contains a cycle")
	ErrInvalidInput    = errors.New("f13: invalid request payload")
)

type WorkflowEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type OutboxRecord struct {
	ID            string          `json:"id"`
	TenantID      string          `json:"tenant_id"`
	SpecVersion   string          `json:"spec_version"`
	EventType     string          `json:"event_type"`
	Source        string          `json:"source"`
	Subject       string          `json:"subject"`
	Data          json.RawMessage `json:"data"`
	WorkflowEdges []WorkflowEdge  `json:"workflow_edges"`
	TargetURL     string          `json:"target_url"`
	Signature     string          `json:"signature_hmac_sha256"`
	Status        string          `json:"status"`
	Attempts      int             `json:"attempts"`
	MaxAttempts   int             `json:"max_attempts"`
	LastErrorCode string          `json:"last_error_code,omitempty"`
	Version       int64           `json:"version"`
	DeletedAt     string          `json:"deleted_at,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

type Repository struct {
	db *bolt.DB
}

func NewRepository(db *bolt.DB) (*Repository, error) {
	if db == nil {
		return nil, errors.New("f13: db is required")
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists([]byte(outboxBucket))
		return err
	}); err != nil {
		return nil, err
	}
	return &Repository{db: db}, nil
}

func recordKey(tenantID, id string) []byte {
	return []byte(fmt.Sprintf("%s\x00%s", tenantID, id))
}

func (r *Repository) Create(rec OutboxRecord) (OutboxRecord, error) {
	now := time.Now().UTC()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	rec.UpdatedAt = now
	if rec.Version <= 0 {
		rec.Version = 1
	}
	err := r.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(outboxBucket))
		k := recordKey(rec.TenantID, rec.ID)
		if existingRaw := b.Get(k); existingRaw != nil {
			var existing OutboxRecord
			if err := json.Unmarshal(existingRaw, &existing); err == nil && existing.DeletedAt != "" {
				return ErrAlreadyDeleted
			}
			return ErrVersionConflict
		}
		raw, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		return b.Put(k, raw)
	})
	return rec, err
}

func (r *Repository) Get(tenantID, id string) (OutboxRecord, error) {
	var rec OutboxRecord
	err := r.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket([]byte(outboxBucket)).Get(recordKey(tenantID, id))
		if raw == nil {
			return ErrNotFound
		}
		if err := json.Unmarshal(raw, &rec); err != nil {
			return err
		}
		if rec.DeletedAt != "" {
			return ErrNotFound
		}
		return nil
	})
	return rec, err
}

func (r *Repository) ListByTenant(tenantID string) ([]OutboxRecord, error) {
	prefix := []byte(tenantID + "\x00")
	out := make([]OutboxRecord, 0)
	err := r.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket([]byte(outboxBucket)).Cursor()
		for k, v := c.Seek(prefix); k != nil && len(k) >= len(prefix) && string(k[:len(prefix)]) == string(prefix); k, v = c.Next() {
			var rec OutboxRecord
			if err := json.Unmarshal(v, &rec); err != nil {
				return err
			}
			if rec.DeletedAt == "" {
				out = append(out, rec)
			}
		}
		return nil
	})
	return out, err
}

func (r *Repository) UpdateWithVersion(tenantID, id string, expectedVersion int64, fn func(*OutboxRecord)) (OutboxRecord, error) {
	var rec OutboxRecord
	err := r.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(outboxBucket))
		k := recordKey(tenantID, id)
		raw := b.Get(k)
		if raw == nil {
			return ErrNotFound
		}
		if err := json.Unmarshal(raw, &rec); err != nil {
			return err
		}
		if rec.DeletedAt != "" {
			return ErrAlreadyDeleted
		}
		if rec.Version != expectedVersion {
			return ErrVersionConflict
		}
		fn(&rec)
		rec.Version++
		rec.UpdatedAt = time.Now().UTC()
		out, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		return b.Put(k, out)
	})
	return rec, err
}

func (r *Repository) SoftDelete(tenantID, id string, expectedVersion int64) error {
	_, err := r.UpdateWithVersion(tenantID, id, expectedVersion, func(rec *OutboxRecord) {
		rec.DeletedAt = time.Now().UTC().Format(time.RFC3339Nano)
	})
	return err
}

// ValidateWorkflowDAG runs Kahn's topological sort and fails with ErrWorkflowCycle on cycles.
func ValidateWorkflowDAG(edges []WorkflowEdge) error {
	if len(edges) == 0 {
		return nil
	}
	adj := make(map[string][]string)
	inDeg := make(map[string]int)
	for _, e := range edges {
		from, to := strings.TrimSpace(e.From), strings.TrimSpace(e.To)
		if from == "" || to == "" {
			return fmt.Errorf("%w: empty edge node", ErrInvalidInput)
		}
		if from == to {
			return fmt.Errorf("%w: self-loop on %s", ErrWorkflowCycle, from)
		}
		if _, ok := inDeg[from]; !ok {
			inDeg[from] = 0
		}
		inDeg[to]++
		adj[from] = append(adj[from], to)
	}
	queue := make([]string, 0, len(inDeg))
	for n, d := range inDeg {
		if d == 0 {
			queue = append(queue, n)
		}
	}
	visited := 0
	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		visited++
		for _, nxt := range adj[curr] {
			inDeg[nxt]--
			if inDeg[nxt] == 0 {
				queue = append(queue, nxt)
			}
		}
	}
	if visited != len(inDeg) {
		return ErrWorkflowCycle
	}
	return nil
}

type Service struct {
	repo          *Repository
	hmacKey       []byte
	httpClient    *resilienthttp.Client
	allowLoopback bool
}

func NewService(repo *Repository, masterSecret []byte, httpClient *resilienthttp.Client, allowLoopback bool) (*Service, error) {
	key, err := vcrypto.DerivePurposeKey(masterSecret, "r28-f13-cloudevents-hmac")
	if err != nil {
		return nil, err
	}
	if httpClient == nil {
		httpClient = resilienthttp.NewClient(resilienthttp.Config{
			ProviderCode:         ProviderUnavailableCode,
			AllowLoopbackForTest: allowLoopback,
		})
	}
	return &Service{repo: repo, hmacKey: key, httpClient: httpClient, allowLoopback: allowLoopback}, nil
}

type EnqueueRequest struct {
	ID            string          `json:"id"`
	Source        string          `json:"source"`
	Subject       string          `json:"subject"`
	TargetURL     string          `json:"target_url"`
	WorkflowEdges []WorkflowEdge  `json:"workflow_edges"`
	Data          json.RawMessage `json:"data"`
	MaxAttempts   int             `json:"max_attempts"`
}

func (s *Service) Enqueue(tenantID string, req EnqueueRequest) (OutboxRecord, error) {
	if err := resilienthttp.ValidateURL(strings.TrimSpace(req.TargetURL), s.allowLoopback); err != nil {
		return OutboxRecord{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if len(req.Data) == 0 || !json.Valid(req.Data) {
		return OutboxRecord{}, fmt.Errorf("%w: data must be valid JSON", ErrInvalidInput)
	}
	if err := ValidateWorkflowDAG(req.WorkflowEdges); err != nil {
		return OutboxRecord{}, err
	}
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = "ce-" + vcrypto.SHA256Hex(append([]byte(tenantID+req.TargetURL+time.Now().UTC().String()), req.Data...))[:16]
	}
	source := strings.TrimSpace(req.Source)
	if source == "" {
		source = "urn:vipro-vpn:r03-bridge"
	}
	maxAtt := req.MaxAttempts
	if maxAtt <= 0 {
		maxAtt = 3
	}
	sig, err := vcrypto.SignHMACSHA256(s.hmacKey, append([]byte(tenantID+"|"+id+"|"+CloudEventType+"|"), req.Data...))
	if err != nil {
		return OutboxRecord{}, err
	}
	rec := OutboxRecord{
		ID:            id,
		TenantID:      tenantID,
		SpecVersion:   "1.0",
		EventType:     CloudEventType,
		Source:        source,
		Subject:       strings.TrimSpace(req.Subject),
		Data:          req.Data,
		WorkflowEdges: req.WorkflowEdges,
		TargetURL:     strings.TrimSpace(req.TargetURL),
		Signature:     sig,
		Status:        StatusPending,
		MaxAttempts:   maxAtt,
		Version:       1,
	}
	return s.repo.Create(rec)
}

func (s *Service) VerifySignature(rec OutboxRecord) bool {
	return vcrypto.VerifyHMACSHA256(s.hmacKey, append([]byte(rec.TenantID+"|"+rec.ID+"|"+rec.EventType+"|"), rec.Data...), rec.Signature)
}

// Dispatch delivers an outbox record via [SES-2] resilienthttp, transitioning to dispatched, degraded, or dlq.
func (s *Service) Dispatch(ctx context.Context, tenantID, id string) (OutboxRecord, error) {
	rec, err := s.repo.Get(tenantID, id)
	if err != nil {
		return OutboxRecord{}, err
	}
	payload, _ := json.Marshal(rec)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rec.TargetURL, bytes.NewReader(payload))
	if err != nil {
		return OutboxRecord{}, err
	}
	req.Header.Set("Content-Type", "application/cloudevents+json")
	req.Header.Set("X-Vipro-Signature-256", rec.Signature)

	resp, err := s.httpClient.Do(ctx, tenantID, req)
	if err != nil {
		return s.repo.UpdateWithVersion(tenantID, id, rec.Version, func(r *OutboxRecord) {
			r.Attempts++
			r.LastErrorCode = ProviderUnavailableCode
			if r.Attempts >= r.MaxAttempts {
				r.Status = StatusDLQ
			} else {
				r.Status = StatusDegraded
			}
		})
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	return s.repo.UpdateWithVersion(tenantID, id, rec.Version, func(r *OutboxRecord) {
		r.Attempts++
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			r.Status = StatusDispatched
			r.LastErrorCode = ""
		} else {
			r.LastErrorCode = fmt.Sprintf("HTTP_%d", resp.StatusCode)
			if r.Attempts >= r.MaxAttempts {
				r.Status = StatusDLQ
			} else {
				r.Status = StatusDegraded
			}
		}
	})
}

type Handler struct {
	svc     *Service
	repo    *Repository
	guard   *auth.Guard
	idem    *idempotency.Store
	limiter *ratelimit.Limiter
}

func NewHandler(svc *Service, repo *Repository, guard *auth.Guard, idem *idempotency.Store, limiter *ratelimit.Limiter) *Handler {
	if limiter == nil {
		limiter = ratelimit.NewLimiter(20, 40)
	}
	return &Handler{svc: svc, repo: repo, guard: guard, idem: idem, limiter: limiter}
}

func (h *Handler) Register(mux *http.ServeMux) {
	protected := h.guard.Middleware([]string{"admin", "operator", "viewer"}, http.HandlerFunc(h.serveHTTP))
	mux.Handle(CanonicalRoute, protected)
	mux.Handle(CanonicalRoute+"/", protected)
	mux.Handle(AliasRoute, protected)
	mux.Handle(AliasRoute+"/", protected)
}

func (h *Handler) serveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")

	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHENTICATED", "missing principal")
		return
	}
	if requestedTenant := strings.TrimSpace(r.URL.Query().Get("tenant_id")); requestedTenant != "" {
		if err := auth.EnforceTenant(p, requestedTenant); err != nil {
			auth.WriteJSONError(w, http.StatusForbidden, "TENANT_MISMATCH", "cross-tenant access denied")
			return
		}
	}
	if allowed, retryAfter := h.limiter.Allow(p.TenantID); !allowed {
		w.Header().Set("Retry-After", retryAfter.String())
		auth.WriteJSONError(w, http.StatusTooManyRequests, "RATE_LIMITED", "tenant rate limit exceeded")
		return
	}

	switch r.Method {
	case http.MethodGet:
		items, err := h.repo.ListByTenant(p.TenantID)
		if err != nil {
			auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", err.Error())
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"feature_id": "R28-F13",
			"event_type": CloudEventType,
			"items":      items,
		})
	case http.MethodPost:
		if !p.HasRole("admin", "operator") {
			auth.WriteJSONError(w, http.StatusForbidden, "FORBIDDEN_ROLE", "operator or admin required")
			return
		}
		h.handleEnqueue(w, r, p)
	case http.MethodDelete:
		if !p.HasRole("admin") {
			auth.WriteJSONError(w, http.StatusForbidden, "FORBIDDEN_ROLE", "admin required")
			return
		}
		var req struct {
			ID      string `json:"id"`
			Version int64  `json:"version"`
		}
		dec := json.NewDecoder(io.LimitReader(r.Body, 1<<16))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil || req.ID == "" || req.Version <= 0 {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PAYLOAD", "id and positive version required")
			return
		}
		if err := h.repo.SoftDelete(p.TenantID, req.ID, req.Version); err != nil {
			if errors.Is(err, ErrNotFound) {
				auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
				return
			}
			auth.WriteJSONError(w, http.StatusConflict, "VERSION_CONFLICT", err.Error())
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"deleted": true, "id": req.ID})
	default:
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
	}
}

func (h *Handler) handleEnqueue(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil || len(body) == 0 {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PAYLOAD", "request body required")
		return
	}
	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idemKey != "" && h.idem != nil {
		rec, hit, err := h.idem.Lookup(p.TenantID, "r28-f13", idemKey, body)
		if errors.Is(err, idempotency.ErrConflict) {
			auth.WriteJSONError(w, http.StatusConflict, "IDEMPOTENCY_CONFLICT", err.Error())
			return
		}
		if hit {
			w.WriteHeader(rec.StatusCode)
			_, _ = w.Write(rec.ResponseBody)
			return
		}
	}

	var req EnqueueRequest
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "SCHEMA_VALIDATION_FAILED", err.Error())
		return
	}
	rec, err := h.svc.Enqueue(p.TenantID, req)
	if err != nil {
		switch {
		case errors.Is(err, ErrInvalidInput), errors.Is(err, ErrWorkflowCycle):
			auth.WriteJSONError(w, http.StatusBadRequest, "VALIDATION_FAILED", err.Error())
		case errors.Is(err, ErrVersionConflict), errors.Is(err, ErrAlreadyDeleted):
			auth.WriteJSONError(w, http.StatusConflict, "CONFLICT", err.Error())
		default:
			auth.WriteJSONError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		}
		return
	}
	respBytes, _ := json.Marshal(map[string]any{"feature_id": "R28-F13", "record": rec})
	if idemKey != "" && h.idem != nil {
		_ = h.idem.Save(p.TenantID, "r28-f13", idemKey, body, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(respBytes)
}
