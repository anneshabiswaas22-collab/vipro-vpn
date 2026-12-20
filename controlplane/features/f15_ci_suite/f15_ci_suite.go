// Package f15cisuite implements R28-F15: Automated Contract, Load & Regression CI Suite
// (Schema drift detector, IDOR matrix auditor, P95/P99 latency gate, immutable signed ledger).
// Part of #2 (R28-F15), Refs #18.
package f15cisuite

import (
	"bytes"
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
	bolt "go.etcd.io/bbolt"
)

const (
	CanonicalRoute  = "/api/v2/vipro_vpn/automated-contract-load-regression-ci-suite"
	AliasRoute      = "/api/v2/vipro_vpn/ci-quality-suite"
	CloudEventType  = "com.aether.r28.automated_contract_load_regression_ci_suite.v1"
	GenesisHash     = "0000000000000000000000000000000000000000000000000000000000000000"
	bucketSnapshots = "f15_ci_snapshots"
	bucketLedgerTip = "f15_ledger_tip"
	bucketOutbox    = "f15_ci_outbox"
)

var (
	ErrNotFound        = errors.New("f15cisuite: snapshot not found")
	ErrVersionConflict = errors.New("f15cisuite: optimistic lock version conflict")
	ErrDeletedRecord   = errors.New("f15cisuite: deleted snapshot cannot be resurrected")
	ErrValidation      = errors.New("f15cisuite: validation error")
)

// IDORProbeResult records a single cross-tenant isolation probe outcome.
type IDORProbeResult struct {
	Route          string `json:"route"`
	Method         string `json:"method"`
	ExpectedStatus int    `json:"expected_status"`
	ActualStatus   int    `json:"actual_status"`
}

// EvaluateSuiteRequest runs schema drift, IDOR matrix, and P95/P99 latency gates.
type EvaluateSuiteRequest struct {
	SnapshotID      string            `json:"snapshot_id"`
	SuiteName       string            `json:"suite_name"`
	BaselineSchema  map[string]string `json:"baseline_schema"`
	CandidateSchema map[string]string `json:"candidate_schema"`
	IDORProbes      []IDORProbeResult `json:"idor_probes"`
	LatencySamples  []float64         `json:"latency_samples_ms"`
	SLAThresholdMs  float64           `json:"sla_threshold_ms"`
	ExpectedVersion int64             `json:"expected_version,omitempty"`
}

// QualitySnapshot is persisted in bbolt with a hash-chained HMAC-SHA256 ledger signature.
type QualitySnapshot struct {
	SnapshotID            string    `json:"snapshot_id"`
	TenantID              string    `json:"tenant_id"`
	SuiteName             string    `json:"suite_name"`
	BaselineSchemaSHA256  string    `json:"baseline_schema_sha256"`
	CandidateSchemaSHA256 string    `json:"candidate_schema_sha256"`
	SchemaDriftDetected   bool      `json:"schema_drift_detected"`
	DriftDetails          []string  `json:"drift_details"`
	IDORMatrixPassed      bool      `json:"idor_matrix_passed"`
	IDORFailures          []string  `json:"idor_failures"`
	P95LatencyMs          float64   `json:"p95_latency_ms"`
	P99LatencyMs          float64   `json:"p99_latency_ms"`
	SLAThresholdMs        float64   `json:"sla_threshold_ms"`
	Status                string    `json:"status"`
	PrevLedgerHash        string    `json:"prev_ledger_hash"`
	LedgerHash            string    `json:"ledger_hash"`
	HMACSignature         string    `json:"hmac_signature"`
	Version               int64     `json:"version"`
	DeletedAt             *string   `json:"deleted_at,omitempty"`
	CreatedAt             time.Time `json:"created_at"`
	UpdatedAt             time.Time `json:"updated_at"`
}

// LedgerVerificationResult summarizes chain integrity verification for a tenant.
type LedgerVerificationResult struct {
	TenantID     string `json:"tenant_id"`
	CheckedCount int    `json:"checked_count"`
	Valid        bool   `json:"valid"`
	BrokenAtID   string `json:"broken_at_id,omitempty"`
	Reason       string `json:"reason,omitempty"`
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

// CanonicalSchemaHash produces a deterministic SHA-256 over sorted field->type pairs.
func CanonicalSchemaHash(schema map[string]string) string {
	keys := make([]string, 0, len(schema))
	for k := range schema {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sb strings.Builder
	for _, k := range keys {
		sb.WriteString(k)
		sb.WriteString("=")
		sb.WriteString(schema[k])
		sb.WriteString(";")
	}
	return vcrypto.SHA256Hex([]byte(sb.String()))
}

// DetectSchemaDrift returns breaking contract changes (removed fields or type mutations).
func DetectSchemaDrift(baseline, candidate map[string]string) []string {
	var drifts []string
	keys := make([]string, 0, len(baseline))
	for k := range baseline {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		baseType := baseline[k]
		candType, exists := candidate[k]
		if !exists {
			drifts = append(drifts, fmt.Sprintf("breaking:field_removed:%s", k))
		} else if candType != baseType {
			drifts = append(drifts, fmt.Sprintf("breaking:type_changed:%s:%s->%s", k, baseType, candType))
		}
	}
	return drifts
}

// AuditIDORMatrix checks that every cross-tenant probe returned 401 or 403 (or matched expected).
func AuditIDORMatrix(probes []IDORProbeResult) (bool, []string) {
	var failures []string
	for _, p := range probes {
		exp := p.ExpectedStatus
		if exp == 0 {
			exp = http.StatusForbidden
		}
		if p.ActualStatus != exp && p.ActualStatus != http.StatusUnauthorized && p.ActualStatus != http.StatusForbidden {
			failures = append(failures, fmt.Sprintf("%s %s: expected=%d actual=%d", p.Method, p.Route, exp, p.ActualStatus))
		}
	}
	return len(failures) == 0, failures
}

// ComputePercentile computes the nearest-rank percentile (0 < p <= 100) from latency samples.
func ComputePercentile(samples []float64, p float64) float64 {
	if len(samples) == 0 {
		return 0
	}
	cp := make([]float64, len(samples))
	copy(cp, samples)
	sort.Float64s(cp)
	rank := int(math.Ceil((p / 100.0) * float64(len(cp))))
	if rank < 1 {
		rank = 1
	}
	if rank > len(cp) {
		rank = len(cp)
	}
	return math.Round(cp[rank-1]*1000) / 1000
}

func canonicalLedgerPayload(s QualitySnapshot) []byte {
	msg := fmt.Sprintf("%s|%s|%s|%s|%s|%t|%t|%.3f|%.3f|%.3f|%s|%s",
		s.PrevLedgerHash,
		s.TenantID,
		s.SnapshotID,
		s.SuiteName,
		s.CandidateSchemaSHA256,
		s.SchemaDriftDetected,
		s.IDORMatrixPassed,
		s.P95LatencyMs,
		s.P99LatencyMs,
		s.SLAThresholdMs,
		s.Status,
		s.CreatedAt.UTC().Format(time.RFC3339Nano),
	)
	return []byte(msg)
}

// Repository manages ACID bbolt storage and immutable signed ledger chains for R28-F15.
type Repository struct {
	db        *bolt.DB
	ledgerKey []byte
	outboxKey []byte
}

// NewRepository initializes buckets and derives dedicated purpose keys.
func NewRepository(db *bolt.DB, masterSecret []byte) (*Repository, error) {
	if db == nil {
		return nil, errors.New("f15cisuite: nil bbolt db")
	}
	ledgerKey, err := vcrypto.DerivePurposeKey(masterSecret, "vipro-vpn:f15:quality-ledger")
	if err != nil {
		return nil, err
	}
	outboxKey, err := vcrypto.DerivePurposeKey(masterSecret, "vipro-vpn:f15:cloudevents-outbox")
	if err != nil {
		return nil, err
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range []string{bucketSnapshots, bucketLedgerTip, bucketOutbox} {
			if _, e := tx.CreateBucketIfNotExists([]byte(b)); e != nil {
				return e
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &Repository{db: db, ledgerKey: ledgerKey, outboxKey: outboxKey}, nil
}

func snapshotKey(tenantID, snapshotID string) []byte {
	return []byte(tenantID + "::" + snapshotID)
}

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
		ID:            fmt.Sprintf("ce-f15-%d-%s", now.UnixNano(), hash[:12]),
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

// EvaluateAndRecord executes all CI gates and appends an immutable signed snapshot.
func (r *Repository) EvaluateAndRecord(tenantID string, req EvaluateSuiteRequest) (QualitySnapshot, error) {
	if strings.TrimSpace(req.SnapshotID) == "" || strings.TrimSpace(req.SuiteName) == "" {
		return QualitySnapshot{}, fmt.Errorf("%w: snapshot_id and suite_name are required", ErrValidation)
	}
	if req.SLAThresholdMs <= 0 {
		req.SLAThresholdMs = 250.0
	}

	drifts := DetectSchemaDrift(req.BaselineSchema, req.CandidateSchema)
	idorOK, idorFailures := AuditIDORMatrix(req.IDORProbes)
	p95 := ComputePercentile(req.LatencySamples, 95)
	p99 := ComputePercentile(req.LatencySamples, 99)

	status := "PASSED"
	if len(drifts) > 0 || !idorOK || p95 > req.SLAThresholdMs {
		status = "FAILED"
	}

	now := time.Now().UTC()
	var result QualitySnapshot
	err := r.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketSnapshots))
		tipBucket := tx.Bucket([]byte(bucketLedgerTip))
		k := snapshotKey(tenantID, req.SnapshotID)

		if existing := b.Get(k); existing != nil {
			var cur QualitySnapshot
			if err := json.Unmarshal(existing, &cur); err != nil {
				return err
			}
			if cur.DeletedAt != nil {
				return ErrDeletedRecord
			}
			if req.ExpectedVersion == 0 || cur.Version != req.ExpectedVersion {
				return ErrVersionConflict
			}
			// Snapshots are append-only in ledger; updating an existing ID requires version match
			// and re-links onto the current tenant ledger tip.
		} else if req.ExpectedVersion > 0 {
			return ErrVersionConflict
		}

		prevHash := GenesisHash
		if tip := tipBucket.Get([]byte(tenantID)); len(tip) > 0 {
			prevHash = string(tip)
		}

		snap := QualitySnapshot{
			SnapshotID:            req.SnapshotID,
			TenantID:              tenantID,
			SuiteName:             req.SuiteName,
			BaselineSchemaSHA256:  CanonicalSchemaHash(req.BaselineSchema),
			CandidateSchemaSHA256: CanonicalSchemaHash(req.CandidateSchema),
			SchemaDriftDetected:   len(drifts) > 0,
			DriftDetails:          drifts,
			IDORMatrixPassed:      idorOK,
			IDORFailures:          idorFailures,
			P95LatencyMs:          p95,
			P99LatencyMs:          p99,
			SLAThresholdMs:        req.SLAThresholdMs,
			Status:                status,
			PrevLedgerHash:        prevHash,
			Version:               1,
			CreatedAt:             now,
			UpdatedAt:             now,
		}
		if snap.DriftDetails == nil {
			snap.DriftDetails = []string{}
		}
		if snap.IDORFailures == nil {
			snap.IDORFailures = []string{}
		}
		payload := canonicalLedgerPayload(snap)
		snap.LedgerHash = vcrypto.SHA256Hex(payload)
		sig, err := vcrypto.SignHMACSHA256(r.ledgerKey, []byte(snap.LedgerHash))
		if err != nil {
			return err
		}
		snap.HMACSignature = sig

		raw, err := json.Marshal(snap)
		if err != nil {
			return err
		}
		if err := b.Put(k, raw); err != nil {
			return err
		}
		if err := tipBucket.Put([]byte(tenantID), []byte(snap.LedgerHash)); err != nil {
			return err
		}
		result = snap
		return r.appendOutboxTx(tx, tenantID, "snapshot:"+snap.SnapshotID, snap)
	})
	return result, err
}

// SoftDeleteSnapshot tombstones a snapshot without deleting ledger history.
func (r *Repository) SoftDeleteSnapshot(tenantID, snapshotID string) error {
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	return r.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketSnapshots))
		k := snapshotKey(tenantID, snapshotID)
		existing := b.Get(k)
		if existing == nil {
			return ErrNotFound
		}
		var cur QualitySnapshot
		if err := json.Unmarshal(existing, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return ErrNotFound
		}
		cur.DeletedAt = &nowStr
		cur.Version++
		cur.UpdatedAt = time.Now().UTC()
		raw, err := json.Marshal(cur)
		if err != nil {
			return err
		}
		return b.Put(k, raw)
	})
}

// ListSnapshots returns active snapshots for a tenant ordered by creation time.
func (r *Repository) ListSnapshots(tenantID string) ([]QualitySnapshot, error) {
	prefix := []byte(tenantID + "::")
	var out []QualitySnapshot
	err := r.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket([]byte(bucketSnapshots)).Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var snap QualitySnapshot
			if err := json.Unmarshal(v, &snap); err != nil {
				return err
			}
			if snap.DeletedAt == nil {
				out = append(out, snap)
			}
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, err
}

// VerifyLedgerChain validates hash links and HMAC-SHA256 signatures across all tenant snapshots.
func (r *Repository) VerifyLedgerChain(tenantID string) (LedgerVerificationResult, error) {
	prefix := []byte(tenantID + "::")
	var all []QualitySnapshot
	err := r.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket([]byte(bucketSnapshots)).Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var snap QualitySnapshot
			if err := json.Unmarshal(v, &snap); err != nil {
				return err
			}
			all = append(all, snap)
		}
		return nil
	})
	if err != nil {
		return LedgerVerificationResult{}, err
	}
	sort.Slice(all, func(i, j int) bool {
		return all[i].CreatedAt.Before(all[j].CreatedAt)
	})

	expectedPrev := GenesisHash
	for _, snap := range all {
		if snap.PrevLedgerHash != expectedPrev {
			return LedgerVerificationResult{
				TenantID:     tenantID,
				CheckedCount: len(all),
				Valid:        false,
				BrokenAtID:   snap.SnapshotID,
				Reason:       "prev_ledger_hash_mismatch",
			}, nil
		}
		recomputed := vcrypto.SHA256Hex(canonicalLedgerPayload(snap))
		if !vcrypto.ConstantTimeEqual([]byte(recomputed), []byte(snap.LedgerHash)) {
			return LedgerVerificationResult{
				TenantID:     tenantID,
				CheckedCount: len(all),
				Valid:        false,
				BrokenAtID:   snap.SnapshotID,
				Reason:       "ledger_hash_tampered",
			}, nil
		}
		if !vcrypto.VerifyHMACSHA256(r.ledgerKey, []byte(snap.LedgerHash), snap.HMACSignature) {
			return LedgerVerificationResult{
				TenantID:     tenantID,
				CheckedCount: len(all),
				Valid:        false,
				BrokenAtID:   snap.SnapshotID,
				Reason:       "hmac_signature_invalid",
			}, nil
		}
		expectedPrev = snap.LedgerHash
	}
	return LedgerVerificationResult{
		TenantID:     tenantID,
		CheckedCount: len(all),
		Valid:        true,
	}, nil
}

// Handler wires HTTP endpoints with fail-closed auth, rate limiting, and DB-backed idempotency.
type Handler struct {
	repo    *Repository
	guard   *auth.Guard
	idem    *idempotency.Store
	limiter *ratelimit.Limiter
}

// NewHandler creates the HTTP handler for R28-F15.
func NewHandler(repo *Repository, guard *auth.Guard, idem *idempotency.Store, limiter *ratelimit.Limiter) *Handler {
	return &Handler{repo: repo, guard: guard, idem: idem, limiter: limiter}
}

// RegisterRoutes mounts canonical and alias endpoints on mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	for _, base := range []string{CanonicalRoute, AliasRoute} {
		mux.Handle(base+"/snapshots", h.guard.Middleware([]string{"viewer", "operator", "admin"}, http.HandlerFunc(h.handleSnapshots)))
		mux.Handle(base+"/snapshots/", h.guard.Middleware([]string{"operator", "admin"}, http.HandlerFunc(h.handleSnapshotByID)))
		mux.Handle(base+"/verify-ledger", h.guard.Middleware([]string{"viewer", "operator", "admin"}, http.HandlerFunc(h.handleVerifyLedger)))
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

func (h *Handler) handleSnapshots(w http.ResponseWriter, r *http.Request) {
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
		snaps, err := h.repo.ListSnapshots(p.TenantID)
		if err != nil {
			auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to list snapshots")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"snapshots": snaps, "count": len(snaps)})
	case http.MethodPost:
		var raw bytes.Buffer
		if _, err := raw.ReadFrom(http.MaxBytesReader(w, r.Body, 1<<20)); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", "request body unreadable")
			return
		}
		idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
		if idemKey != "" && h.idem != nil {
			rec, found, err := h.idem.Lookup(p.TenantID, "f15:snapshots", idemKey, raw.Bytes())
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
		var req EvaluateSuiteRequest
		if err := json.Unmarshal(raw.Bytes(), &req); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
			return
		}
		snap, err := h.repo.EvaluateAndRecord(p.TenantID, req)
		if err != nil {
			switch {
			case errors.Is(err, ErrValidation):
				auth.WriteJSONError(w, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
			case errors.Is(err, ErrVersionConflict), errors.Is(err, ErrDeletedRecord):
				auth.WriteJSONError(w, http.StatusConflict, "STATE_CONFLICT", err.Error())
			default:
				auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to record snapshot")
			}
			return
		}
		respBytes := writeJSON(w, http.StatusCreated, snap)
		if idemKey != "" && h.idem != nil {
			_ = h.idem.Save(p.TenantID, "f15:snapshots", idemKey, raw.Bytes(), http.StatusCreated, respBytes, idempotency.DefaultTTL)
		}
	default:
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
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
	if r.Method != http.MethodDelete {
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		return
	}
	parts := strings.Split(strings.TrimSuffix(r.URL.Path, "/"), "/")
	id := parts[len(parts)-1]
	if err := h.repo.SoftDeleteSnapshot(p.TenantID, id); err != nil {
		if errors.Is(err, ErrNotFound) {
			auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "snapshot not found")
			return
		}
		auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to delete snapshot")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "snapshot_id": id})
}

func (h *Handler) handleVerifyLedger(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}
	if !h.checkRateLimit(w, p.TenantID) {
		return
	}
	if r.Method != http.MethodGet {
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		return
	}
	res, err := h.repo.VerifyLedgerChain(p.TenantID)
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "LEDGER_ERROR", "failed to verify ledger")
		return
	}
	status := http.StatusOK
	if !res.Valid {
		status = http.StatusConflict
	}
	writeJSON(w, status, res)
}
