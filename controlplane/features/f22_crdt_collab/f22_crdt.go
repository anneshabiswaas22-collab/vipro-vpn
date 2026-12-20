// Package f22crdt implements R28-F22: R11 CRDT Multiplayer Co-Editing & Presence
// (LWW-Element-Map CRDT with Lamport vector-clock delta sync, multiplayer presence leases,
// OWN-06 external sync fallback, <40ms P95 edit propagation SLA).
// Part of #2 (R28-F22), Refs #18.
package f22crdt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"sort"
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
	CanonicalRoute      = "/api/v2/vipro_vpn/r11-crdt-multiplayer-co-editing-presence"
	AliasRoute          = "/api/v2/vipro_vpn/crdt-collab"
	CloudEventType      = "com.aether.r28.r11_crdt_multiplayer_co_editing_presence.v1"
	ProviderUnavailable = "OWN06_PROVIDER_UNAVAILABLE"
	bucketSnapshots     = "f22_crdt_snapshots"
	bucketPresence      = "f22_crdt_presence"
	bucketOutbox        = "f22_crdt_outbox"
)

var (
	ErrNotFound        = errors.New("f22crdt: document not found")
	ErrVersionConflict = errors.New("f22crdt: optimistic lock version conflict")
	ErrDeletedRecord   = errors.New("f22crdt: deleted document cannot be resurrected")
	ErrValidation      = errors.New("f22crdt: validation error")
)

// CRDTEntry is a single LWW-Element-Map register with deterministic tie-breaking.
type CRDTEntry struct {
	Value     string `json:"value"`
	Lamport   uint64 `json:"lamport"`
	ReplicaID string `json:"replica_id"`
	Deleted   bool   `json:"deleted,omitempty"`
}

// CRDTSnapshot stores a tenant-scoped CRDT document state and state vector.
type CRDTSnapshot struct {
	DocID          string               `json:"doc_id"`
	TenantID       string               `json:"tenant_id"`
	StateVector    map[string]uint64    `json:"state_vector"`
	Entries        map[string]CRDTEntry `json:"entries"`
	SnapshotSHA256 string               `json:"snapshot_sha256"`
	ProviderStatus string               `json:"provider_status"`
	Version        int64                `json:"version"`
	DeletedAt      *string              `json:"deleted_at,omitempty"`
	CreatedAt      time.Time            `json:"created_at"`
	UpdatedAt      time.Time            `json:"updated_at"`
}

// PresenceRecord tracks an active editor's cursor and lease expiration.
type PresenceRecord struct {
	DocID     string    `json:"doc_id"`
	TenantID  string    `json:"tenant_id"`
	ActorID   string    `json:"actor_id"`
	CursorPos int       `json:"cursor_pos"`
	Status    string    `json:"status"`
	ExpiresAt time.Time `json:"expires_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ApplyDeltaRequest merges a CRDT delta update into a document.
type ApplyDeltaRequest struct {
	DocID           string               `json:"doc_id"`
	ReplicaID       string               `json:"replica_id"`
	DeltaEntries    map[string]CRDTEntry `json:"delta_entries"`
	UpstreamURL     string               `json:"upstream_url,omitempty"`
	ExpectedVersion int64                `json:"expected_version,omitempty"`
}

// PresenceHeartbeatRequest refreshes an editor's presence lease.
type PresenceHeartbeatRequest struct {
	DocID      string `json:"doc_id"`
	CursorPos  int    `json:"cursor_pos"`
	Status     string `json:"status"`
	TTLSeconds int    `json:"ttl_seconds,omitempty"`
}

// CloudEventRecord stores signed CloudEvents in the durable bbolt outbox.
type CloudEventRecord struct {
	ID            string    `json:"id"`
	Type          string    `json:"type"`
	TenantID      string    `json:"tenant_id"`
	Subject       string    `json:"subject"`
	PayloadSHA256 string    `json:"payload_sha256"`
	HMACSignature string    `json:"hmac_signature"`
	CreatedAt     time.Time `json:"created_at"`
}

// MergeCRDT applies incoming entries using commutative, associative, idempotent LWW rules.
func MergeCRDT(target, incoming map[string]CRDTEntry, sv map[string]uint64) {
	for k, inc := range incoming {
		cur, exists := target[k]
		if !exists || inc.Lamport > cur.Lamport || (inc.Lamport == cur.Lamport && inc.ReplicaID > cur.ReplicaID) {
			target[k] = inc
		}
		if inc.ReplicaID != "" && inc.Lamport > sv[inc.ReplicaID] {
			sv[inc.ReplicaID] = inc.Lamport
		}
	}
}

func computeSnapshotHash(entries map[string]CRDTEntry) string {
	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sb strings.Builder
	for _, k := range keys {
		e := entries[k]
		sb.WriteString(fmt.Sprintf("%s=%s:%d:%s:%t;", k, e.Value, e.Lamport, e.ReplicaID, e.Deleted))
	}
	return vcrypto.SHA256Hex([]byte(sb.String()))
}

// Repository manages ACID bbolt storage for R28-F22.
type Repository struct {
	db        *bolt.DB
	outboxKey []byte
}

// NewRepository initializes buckets and derives the CloudEvents outbox key.
func NewRepository(db *bolt.DB, masterSecret []byte) (*Repository, error) {
	if db == nil {
		return nil, errors.New("f22crdt: nil bbolt db")
	}
	key, err := vcrypto.DerivePurposeKey(masterSecret, "vipro-vpn:f22:cloudevents-outbox")
	if err != nil {
		return nil, err
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range []string{bucketSnapshots, bucketPresence, bucketOutbox} {
			if _, e := tx.CreateBucketIfNotExists([]byte(b)); e != nil {
				return e
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &Repository{db: db, outboxKey: key}, nil
}

func docKey(tenantID, docID string) []byte { return []byte(tenantID + "::" + docID) }

func (r *Repository) appendOutboxTx(tx *bolt.Tx, tenantID, subject string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	hash := vcrypto.SHA256Hex(raw)
	sig, err := vcrypto.SignHMACSHA256(r.outboxKey, raw)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	rec := CloudEventRecord{
		ID:            fmt.Sprintf("ce-f22-%d-%s", now.UnixNano(), hash[:12]),
		Type:          CloudEventType,
		TenantID:      tenantID,
		Subject:       subject,
		PayloadSHA256: hash,
		HMACSignature: sig,
		CreatedAt:     now,
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return tx.Bucket([]byte(bucketOutbox)).Put([]byte(tenantID+"::"+rec.ID), b)
}

// ApplyDelta merges CRDT delta entries with optimistic locking and non-resurrection.
func (r *Repository) ApplyDelta(tenantID string, req ApplyDeltaRequest, providerStatus string) (CRDTSnapshot, error) {
	if strings.TrimSpace(req.DocID) == "" || len(req.DeltaEntries) == 0 {
		return CRDTSnapshot{}, fmt.Errorf("%w: doc_id and delta_entries are required", ErrValidation)
	}
	if providerStatus == "" {
		providerStatus = "HEALTHY"
	}
	now := time.Now().UTC()
	var result CRDTSnapshot
	err := r.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketSnapshots))
		k := docKey(tenantID, req.DocID)
		if existing := b.Get(k); existing != nil {
			var cur CRDTSnapshot
			if err := json.Unmarshal(existing, &cur); err != nil {
				return err
			}
			if cur.DeletedAt != nil {
				return ErrDeletedRecord
			}
			if req.ExpectedVersion > 0 && cur.Version != req.ExpectedVersion {
				return ErrVersionConflict
			}
			if cur.Entries == nil {
				cur.Entries = make(map[string]CRDTEntry)
			}
			if cur.StateVector == nil {
				cur.StateVector = make(map[string]uint64)
			}
			MergeCRDT(cur.Entries, req.DeltaEntries, cur.StateVector)
			cur.SnapshotSHA256 = computeSnapshotHash(cur.Entries)
			cur.ProviderStatus = providerStatus
			cur.Version++
			cur.UpdatedAt = now
			result = cur
		} else {
			if req.ExpectedVersion > 0 {
				return ErrVersionConflict
			}
			entries := make(map[string]CRDTEntry)
			sv := make(map[string]uint64)
			MergeCRDT(entries, req.DeltaEntries, sv)
			result = CRDTSnapshot{
				DocID:          req.DocID,
				TenantID:       tenantID,
				StateVector:    sv,
				Entries:        entries,
				SnapshotSHA256: computeSnapshotHash(entries),
				ProviderStatus: providerStatus,
				Version:        1,
				CreatedAt:      now,
				UpdatedAt:      now,
			}
		}
		raw, err := json.Marshal(result)
		if err != nil {
			return err
		}
		if err := b.Put(k, raw); err != nil {
			return err
		}
		return r.appendOutboxTx(tx, tenantID, "crdt:"+result.DocID, result)
	})
	return result, err
}

// GetSnapshot loads an active CRDT snapshot for a tenant.
func (r *Repository) GetSnapshot(tenantID, docID string) (CRDTSnapshot, error) {
	var snap CRDTSnapshot
	err := r.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket([]byte(bucketSnapshots)).Get(docKey(tenantID, docID))
		if raw == nil {
			return ErrNotFound
		}
		if err := json.Unmarshal(raw, &snap); err != nil {
			return err
		}
		if snap.DeletedAt != nil {
			return ErrNotFound
		}
		return nil
	})
	return snap, err
}

// SoftDeleteSnapshot tombstones a CRDT document so it cannot be resurrected.
func (r *Repository) SoftDeleteSnapshot(tenantID, docID string) error {
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	return r.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketSnapshots))
		k := docKey(tenantID, docID)
		raw := b.Get(k)
		if raw == nil {
			return ErrNotFound
		}
		var cur CRDTSnapshot
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return ErrNotFound
		}
		cur.DeletedAt = &nowStr
		cur.Version++
		cur.UpdatedAt = time.Now().UTC()
		out, err := json.Marshal(cur)
		if err != nil {
			return err
		}
		return b.Put(k, out)
	})
}

// UpdatePresence stores a bounded TTL presence lease for an active editor.
func (r *Repository) UpdatePresence(tenantID, actorID string, req PresenceHeartbeatRequest) (PresenceRecord, error) {
	if strings.TrimSpace(req.DocID) == "" {
		return PresenceRecord{}, fmt.Errorf("%w: doc_id is required", ErrValidation)
	}
	ttl := req.TTLSeconds
	if ttl <= 0 || ttl > 300 {
		ttl = 30
	}
	now := time.Now().UTC()
	rec := PresenceRecord{
		DocID:     req.DocID,
		TenantID:  tenantID,
		ActorID:   actorID,
		CursorPos: req.CursorPos,
		Status:    req.Status,
		ExpiresAt: now.Add(time.Duration(ttl) * time.Second),
		UpdatedAt: now,
	}
	err := r.db.Update(func(tx *bolt.Tx) error {
		raw, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		return tx.Bucket([]byte(bucketPresence)).Put([]byte(tenantID+"::"+req.DocID+"::"+actorID), raw)
	})
	return rec, err
}

// ListActivePresence returns non-expired editors for a tenant document.
func (r *Repository) ListActivePresence(tenantID, docID string) ([]PresenceRecord, error) {
	prefix := []byte(tenantID + "::" + docID + "::")
	now := time.Now().UTC()
	var out []PresenceRecord
	err := r.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket([]byte(bucketPresence)).Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var p PresenceRecord
			if err := json.Unmarshal(v, &p); err != nil {
				return err
			}
			if p.ExpiresAt.After(now) {
				out = append(out, p)
			}
		}
		return nil
	})
	return out, err
}

// Service coordinates CRDT delta propagation and OWN-06 external WS/HTTP bridge fallback.
type Service struct {
	repo       *Repository
	httpClient *resilienthttp.Client
}

// NewService creates a Service with resilient OWN-06 client.
func NewService(repo *Repository, httpClient *resilienthttp.Client) *Service {
	if httpClient == nil {
		httpClient = resilienthttp.NewClient(resilienthttp.Config{
			ProviderCode:   ProviderUnavailable,
			ConnectTimeout: 2 * time.Second,
			RequestTimeout: 5 * time.Second,
			MaxRetries:     2,
			FailureLimit:   3,
			Window:         30 * time.Second,
			BaseBackoff:    50 * time.Millisecond,
		})
	}
	return &Service{repo: repo, httpClient: httpClient}
}

// SyncDelta propagates delta locally and optionally relays to OWN-06 with degraded fallback.
func (s *Service) SyncDelta(ctx context.Context, tenantID string, req ApplyDeltaRequest) (CRDTSnapshot, bool, float64, error) {
	start := time.Now()
	providerStatus := "HEALTHY"
	degraded := false
	if strings.TrimSpace(req.UpstreamURL) != "" {
		payload, _ := json.Marshal(req)
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, req.UpstreamURL, bytes.NewReader(payload))
		if err != nil {
			return CRDTSnapshot{}, false, 0, fmt.Errorf("%w: invalid upstream_url", ErrValidation)
		}
		httpReq.Header.Set("Content-Type", "application/json")
		resp, callErr := s.httpClient.Do(ctx, tenantID, httpReq)
		if callErr != nil || (resp != nil && resp.StatusCode >= 500) {
			providerStatus = ProviderUnavailable
			degraded = true
		}
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
	}
	snap, err := s.repo.ApplyDelta(tenantID, req, providerStatus)
	elapsedMs := math.Round((float64(time.Since(start).Microseconds())/1000.0)*1000) / 1000
	return snap, degraded, elapsedMs, err
}

// Handler wires HTTP endpoints with fail-closed auth, rate limiting, and DB-backed idempotency.
type Handler struct {
	svc     *Service
	guard   *auth.Guard
	idem    *idempotency.Store
	limiter *ratelimit.Limiter
}

// NewHandler creates the HTTP handler for R28-F22.
func NewHandler(svc *Service, guard *auth.Guard, idem *idempotency.Store, limiter *ratelimit.Limiter) *Handler {
	return &Handler{svc: svc, guard: guard, idem: idem, limiter: limiter}
}

// RegisterRoutes mounts canonical and alias endpoints on mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	for _, base := range []string{CanonicalRoute, AliasRoute} {
		mux.Handle(base+"/deltas", h.guard.Middleware([]string{"operator", "admin"}, http.HandlerFunc(h.handleDeltas)))
		mux.Handle(base+"/snapshots/", h.guard.Middleware([]string{"viewer", "operator", "admin"}, http.HandlerFunc(h.handleSnapshotByID)))
		mux.Handle(base+"/presence", h.guard.Middleware([]string{"viewer", "operator", "admin"}, http.HandlerFunc(h.handlePresence)))
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) []byte {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	raw, _ := json.Marshal(payload)
	_, _ = w.Write(raw)
	return raw
}

func (h *Handler) checkRateLimit(w http.ResponseWriter, tenantID string) bool {
	if h.limiter == nil {
		return true
	}
	ok, retryAfter := h.limiter.Allow(tenantID)
	if !ok {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", int(math.Ceil(retryAfter.Seconds()))))
		auth.WriteJSONError(w, http.StatusTooManyRequests, "RATE_LIMITED", "tenant rate limit exceeded")
		return false
	}
	return true
}

func (h *Handler) handleDeltas(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}
	if !h.checkRateLimit(w, p.TenantID) {
		return
	}
	if r.Method != http.MethodPost {
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		return
	}
	var raw bytes.Buffer
	if _, err := raw.ReadFrom(http.MaxBytesReader(w, r.Body, 1<<20)); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", "request body unreadable")
		return
	}
	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idemKey != "" && h.idem != nil {
		rec, found, err := h.idem.Lookup(p.TenantID, "f22:deltas", idemKey, raw.Bytes())
		if errors.Is(err, idempotency.ErrConflict) {
			auth.WriteJSONError(w, http.StatusConflict, "IDEMPOTENCY_CONFLICT", "idempotency key reused with different payload")
			return
		}
		if found {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Idempotency-Replayed", "true")
			w.WriteHeader(rec.StatusCode)
			_, _ = w.Write(rec.ResponseBody)
			return
		}
	}
	var req ApplyDeltaRequest
	if err := json.Unmarshal(raw.Bytes(), &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	snap, degraded, elapsedMs, err := h.svc.SyncDelta(r.Context(), p.TenantID, req)
	if err != nil {
		switch {
		case errors.Is(err, ErrValidation):
			auth.WriteJSONError(w, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
		case errors.Is(err, ErrVersionConflict), errors.Is(err, ErrDeletedRecord):
			auth.WriteJSONError(w, http.StatusConflict, "STATE_CONFLICT", err.Error())
		default:
			auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to apply delta")
		}
		return
	}
	status := http.StatusCreated
	if degraded {
		status = http.StatusAccepted
	}
	respBytes := writeJSON(w, status, map[string]any{
		"snapshot":      snap,
		"degraded":      degraded,
		"provider_code": snap.ProviderStatus,
		"elapsed_ms":    elapsedMs,
	})
	if idemKey != "" && h.idem != nil {
		_ = h.idem.Save(p.TenantID, "f22:deltas", idemKey, raw.Bytes(), status, respBytes, idempotency.DefaultTTL)
	}
}

func (h *Handler) handleSnapshotByID(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}
	if !h.checkRateLimit(w, p.TenantID) {
		return
	}
	parts := strings.Split(strings.TrimSuffix(r.URL.Path, "/"), "/")
	id := parts[len(parts)-1]
	switch r.Method {
	case http.MethodGet:
		snap, err := h.svc.repo.GetSnapshot(p.TenantID, id)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "snapshot not found")
				return
			}
			auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to load snapshot")
			return
		}
		writeJSON(w, http.StatusOK, snap)
	case http.MethodDelete:
		if !p.HasRole("operator", "admin") {
			auth.WriteJSONError(w, http.StatusForbidden, "FORBIDDEN", "operator or admin role required")
			return
		}
		if err := h.svc.repo.SoftDeleteSnapshot(p.TenantID, id); err != nil {
			if errors.Is(err, ErrNotFound) {
				auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "snapshot not found")
				return
			}
			auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to delete snapshot")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "doc_id": id})
	default:
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
	}
}

func (h *Handler) handlePresence(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}
	if !h.checkRateLimit(w, p.TenantID) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		docID := r.URL.Query().Get("doc_id")
		list, err := h.svc.repo.ListActivePresence(p.TenantID, docID)
		if err != nil {
			auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to list presence")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"editors": list, "count": len(list)})
	case http.MethodPost:
		var req PresenceHeartbeatRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10)).Decode(&req); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed presence payload")
			return
		}
		rec, err := h.svc.repo.UpdatePresence(p.TenantID, p.ActorID, req)
		if err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, rec)
	default:
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
	}
}
