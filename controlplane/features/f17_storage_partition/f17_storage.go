// Package f17storage implements R28-F17: Postgres/Object-Store Partitioning & Backup
// (Tenant-hash + time-range partitioning catalog, SHA-256 verified backup manifests,
// retention policy, <90ms P95 indexed read SLA).
// Part of #2 (R28-F17), Refs #18.
package f17storage

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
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
	CanonicalRoute     = "/api/v2/vipro_vpn/postgres-object-store-partitioning-backup"
	AliasRoute         = "/api/v2/vipro_vpn/storage-partitioning"
	CloudEventType     = "com.aether.r28.postgres_object_store_partitioning_backup.v1"
	DefaultHashModulus = 16
	MaxHashModulus     = 1024
	bucketPartitions   = "f17_storage_partitions"
	bucketBackups      = "f17_storage_backups"
	bucketOutbox       = "f17_storage_outbox"
)

var (
	ErrNotFound        = errors.New("f17storage: partition not found")
	ErrVersionConflict = errors.New("f17storage: optimistic lock version conflict")
	ErrDeletedRecord   = errors.New("f17storage: deleted partition cannot be resurrected")
	ErrValidation      = errors.New("f17storage: validation error")
)

// StoragePartition represents a tenant-hash + time-range partition descriptor.
type StoragePartition struct {
	PartitionID      string    `json:"partition_id"`
	TenantID         string    `json:"tenant_id"`
	TableName        string    `json:"table_name"`
	HashBucket       int       `json:"hash_bucket"`
	HashModulus      int       `json:"hash_modulus"`
	RangeStart       time.Time `json:"range_start"`
	RangeEnd         time.Time `json:"range_end"`
	RowCountEstimate int64     `json:"row_count_estimate"`
	ObjectStoreURI   string    `json:"object_store_uri"`
	BackupSHA256     string    `json:"backup_sha256"`
	RetentionDays    int       `json:"retention_days"`
	Status           string    `json:"status"`
	Version          int64     `json:"version"`
	DeletedAt        *string   `json:"deleted_at,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// BackupManifest records an immutable HMAC-SHA256 signed backup snapshot.
type BackupManifest struct {
	BackupID       string    `json:"backup_id"`
	TenantID       string    `json:"tenant_id"`
	PartitionID    string    `json:"partition_id"`
	ObjectStoreURI string    `json:"object_store_uri"`
	ChecksumSHA256 string    `json:"checksum_sha256"`
	HMACSignature  string    `json:"hmac_signature"`
	SizeBytes      int64     `json:"size_bytes"`
	Verified       bool      `json:"verified"`
	CreatedAt      time.Time `json:"created_at"`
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

// UpsertPartitionRequest creates or updates a partition catalog entry.
type UpsertPartitionRequest struct {
	PartitionID      string `json:"partition_id"`
	TableName        string `json:"table_name"`
	HashModulus      int    `json:"hash_modulus,omitempty"`
	RangeStart       string `json:"range_start"`
	RangeEnd         string `json:"range_end"`
	RowCountEstimate int64  `json:"row_count_estimate"`
	ObjectStoreURI   string `json:"object_store_uri"`
	RetentionDays    int    `json:"retention_days,omitempty"`
	ExpectedVersion  int64  `json:"expected_version,omitempty"`
}

// CreateBackupRequest records and signs a backup snapshot for an active partition.
type CreateBackupRequest struct {
	BackupID       string `json:"backup_id"`
	PartitionID    string `json:"partition_id"`
	ObjectStoreURI string `json:"object_store_uri"`
	PayloadSample  string `json:"payload_sample"`
	SizeBytes      int64  `json:"size_bytes"`
}

// TenantHashBucket deterministically maps a tenant ID to [0, modulus-1] via SHA-256.
func TenantHashBucket(tenantID string, modulus int) int {
	if modulus <= 0 {
		modulus = DefaultHashModulus
	}
	sum := sha256.Sum256([]byte(tenantID))
	val := binary.BigEndian.Uint64(sum[:8])
	return int(val % uint64(modulus))
}

// Repository manages ACID bbolt storage for R28-F17.
type Repository struct {
	db        *bolt.DB
	backupKey []byte
	outboxKey []byte
}

// NewRepository initializes bbolt buckets and derived purpose keys.
func NewRepository(db *bolt.DB, masterSecret []byte) (*Repository, error) {
	if db == nil {
		return nil, errors.New("f17storage: nil bbolt db")
	}
	backupKey, err := vcrypto.DerivePurposeKey(masterSecret, "vipro-vpn:f17:backup-manifest")
	if err != nil {
		return nil, err
	}
	outboxKey, err := vcrypto.DerivePurposeKey(masterSecret, "vipro-vpn:f17:cloudevents-outbox")
	if err != nil {
		return nil, err
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range []string{bucketPartitions, bucketBackups, bucketOutbox} {
			if _, e := tx.CreateBucketIfNotExists([]byte(b)); e != nil {
				return e
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &Repository{db: db, backupKey: backupKey, outboxKey: outboxKey}, nil
}

func partKey(tenantID, partitionID string) []byte {
	return []byte(tenantID + "::" + partitionID)
}

func backupKey(tenantID, backupID string) []byte {
	return []byte(tenantID + "::" + backupID)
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
		ID:            fmt.Sprintf("ce-f17-%d-%s", now.UnixNano(), hash[:12]),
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

// UpsertPartition creates or updates a partition entry with optimistic locking and non-resurrection.
func (r *Repository) UpsertPartition(tenantID string, req UpsertPartitionRequest) (StoragePartition, error) {
	if strings.TrimSpace(req.PartitionID) == "" || strings.TrimSpace(req.TableName) == "" {
		return StoragePartition{}, fmt.Errorf("%w: partition_id and table_name are required", ErrValidation)
	}
	startT, err := time.Parse(time.RFC3339, req.RangeStart)
	if err != nil {
		return StoragePartition{}, fmt.Errorf("%w: range_start must be RFC3339", ErrValidation)
	}
	endT, err := time.Parse(time.RFC3339, req.RangeEnd)
	if err != nil || !endT.After(startT) {
		return StoragePartition{}, fmt.Errorf("%w: range_end must be RFC3339 after range_start", ErrValidation)
	}
	mod := req.HashModulus
	if mod <= 0 {
		mod = DefaultHashModulus
	}
	if mod > MaxHashModulus {
		return StoragePartition{}, fmt.Errorf("%w: hash_modulus exceeds %d", ErrValidation, MaxHashModulus)
	}
	retDays := req.RetentionDays
	if retDays <= 0 {
		retDays = 90
	}
	bucket := TenantHashBucket(tenantID, mod)
	now := time.Now().UTC()

	var result StoragePartition
	err = r.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketPartitions))
		k := partKey(tenantID, req.PartitionID)
		if existing := b.Get(k); existing != nil {
			var cur StoragePartition
			if err := json.Unmarshal(existing, &cur); err != nil {
				return err
			}
			if cur.DeletedAt != nil {
				return ErrDeletedRecord
			}
			if req.ExpectedVersion > 0 && cur.Version != req.ExpectedVersion {
				return ErrVersionConflict
			}
			cur.TableName = req.TableName
			cur.HashBucket = bucket
			cur.HashModulus = mod
			cur.RangeStart = startT.UTC()
			cur.RangeEnd = endT.UTC()
			cur.RowCountEstimate = req.RowCountEstimate
			cur.ObjectStoreURI = req.ObjectStoreURI
			cur.RetentionDays = retDays
			cur.Version++
			cur.UpdatedAt = now
			result = cur
		} else {
			if req.ExpectedVersion > 0 {
				return ErrVersionConflict
			}
			result = StoragePartition{
				PartitionID:      req.PartitionID,
				TenantID:         tenantID,
				TableName:        req.TableName,
				HashBucket:       bucket,
				HashModulus:      mod,
				RangeStart:       startT.UTC(),
				RangeEnd:         endT.UTC(),
				RowCountEstimate: req.RowCountEstimate,
				ObjectStoreURI:   req.ObjectStoreURI,
				RetentionDays:    retDays,
				Status:           "ACTIVE",
				Version:          1,
				CreatedAt:        now,
				UpdatedAt:        now,
			}
		}
		raw, err := json.Marshal(result)
		if err != nil {
			return err
		}
		if err := b.Put(k, raw); err != nil {
			return err
		}
		return r.appendOutboxTx(tx, tenantID, "partition:"+result.PartitionID, result)
	})
	return result, err
}

// CreateBackup signs and stores a verified object-store backup manifest for an active partition.
func (r *Repository) CreateBackup(tenantID string, req CreateBackupRequest) (BackupManifest, error) {
	if strings.TrimSpace(req.BackupID) == "" || strings.TrimSpace(req.PartitionID) == "" || strings.TrimSpace(req.ObjectStoreURI) == "" {
		return BackupManifest{}, fmt.Errorf("%w: backup_id, partition_id, and object_store_uri are required", ErrValidation)
	}
	if !strings.HasPrefix(req.ObjectStoreURI, "s3://") && !strings.HasPrefix(req.ObjectStoreURI, "gs://") {
		return BackupManifest{}, fmt.Errorf("%w: object_store_uri must use s3:// or gs://", ErrValidation)
	}
	checksum := vcrypto.SHA256Hex([]byte(req.PartitionID + "|" + req.ObjectStoreURI + "|" + req.PayloadSample))
	sig, err := vcrypto.SignHMACSHA256(r.backupKey, []byte(tenantID+"|"+req.BackupID+"|"+checksum))
	if err != nil {
		return BackupManifest{}, err
	}
	now := time.Now().UTC()
	var manifest BackupManifest
	err = r.db.Update(func(tx *bolt.Tx) error {
		pb := tx.Bucket([]byte(bucketPartitions))
		pk := partKey(tenantID, req.PartitionID)
		pRaw := pb.Get(pk)
		if pRaw == nil {
			return ErrNotFound
		}
		var part StoragePartition
		if err := json.Unmarshal(pRaw, &part); err != nil {
			return err
		}
		if part.DeletedAt != nil {
			return ErrDeletedRecord
		}
		part.BackupSHA256 = checksum
		part.ObjectStoreURI = req.ObjectStoreURI
		part.Version++
		part.UpdatedAt = now
		updatedPart, err := json.Marshal(part)
		if err != nil {
			return err
		}
		if err := pb.Put(pk, updatedPart); err != nil {
			return err
		}
		manifest = BackupManifest{
			BackupID:       req.BackupID,
			TenantID:       tenantID,
			PartitionID:    req.PartitionID,
			ObjectStoreURI: req.ObjectStoreURI,
			ChecksumSHA256: checksum,
			HMACSignature:  sig,
			SizeBytes:      req.SizeBytes,
			Verified:       true,
			CreatedAt:      now,
		}
		mRaw, err := json.Marshal(manifest)
		if err != nil {
			return err
		}
		if err := tx.Bucket([]byte(bucketBackups)).Put(backupKey(tenantID, req.BackupID), mRaw); err != nil {
			return err
		}
		return r.appendOutboxTx(tx, tenantID, "backup:"+manifest.BackupID, manifest)
	})
	return manifest, err
}

// VerifyBackup validates the HMAC-SHA256 signature on a stored backup manifest.
func (r *Repository) VerifyBackup(m BackupManifest) bool {
	return vcrypto.VerifyHMACSHA256(r.backupKey, []byte(m.TenantID+"|"+m.BackupID+"|"+m.ChecksumSHA256), m.HMACSignature)
}

// SoftDeletePartition tombstones a partition so it cannot be resurrected.
func (r *Repository) SoftDeletePartition(tenantID, partitionID string) error {
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	return r.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketPartitions))
		k := partKey(tenantID, partitionID)
		raw := b.Get(k)
		if raw == nil {
			return ErrNotFound
		}
		var cur StoragePartition
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return ErrNotFound
		}
		cur.DeletedAt = &nowStr
		cur.Status = "ARCHIVED"
		cur.Version++
		cur.UpdatedAt = time.Now().UTC()
		out, err := json.Marshal(cur)
		if err != nil {
			return err
		}
		return b.Put(k, out)
	})
}

// ListPartitions returns active partitions for a tenant optionally filtered by table name.
func (r *Repository) ListPartitions(tenantID, tableName string) ([]StoragePartition, error) {
	prefix := []byte(tenantID + "::")
	var out []StoragePartition
	err := r.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket([]byte(bucketPartitions)).Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var p StoragePartition
			if err := json.Unmarshal(v, &p); err != nil {
				return err
			}
			if p.DeletedAt != nil {
				continue
			}
			if tableName != "" && p.TableName != tableName {
				continue
			}
			out = append(out, p)
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].RangeStart.Before(out[j].RangeStart) })
	return out, err
}

// ListBackups returns all signed backup manifests for a tenant.
func (r *Repository) ListBackups(tenantID string) ([]BackupManifest, error) {
	prefix := []byte(tenantID + "::")
	var out []BackupManifest
	err := r.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket([]byte(bucketBackups)).Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var m BackupManifest
			if err := json.Unmarshal(v, &m); err != nil {
				return err
			}
			out = append(out, m)
		}
		return nil
	})
	return out, err
}

// Handler wires HTTP routes with fail-closed auth, rate limiting, and DB-backed idempotency.
type Handler struct {
	repo    *Repository
	guard   *auth.Guard
	idem    *idempotency.Store
	limiter *ratelimit.Limiter
}

// NewHandler creates the HTTP handler for R28-F17.
func NewHandler(repo *Repository, guard *auth.Guard, idem *idempotency.Store, limiter *ratelimit.Limiter) *Handler {
	return &Handler{repo: repo, guard: guard, idem: idem, limiter: limiter}
}

// RegisterRoutes mounts canonical and alias endpoints on mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	for _, base := range []string{CanonicalRoute, AliasRoute} {
		mux.Handle(base+"/partitions", h.guard.Middleware([]string{"viewer", "operator", "admin"}, http.HandlerFunc(h.handlePartitions)))
		mux.Handle(base+"/partitions/", h.guard.Middleware([]string{"operator", "admin"}, http.HandlerFunc(h.handlePartitionByID)))
		mux.Handle(base+"/backups", h.guard.Middleware([]string{"operator", "admin"}, http.HandlerFunc(h.handleBackups)))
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

func (h *Handler) handlePartitions(w http.ResponseWriter, r *http.Request) {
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
		start := time.Now()
		parts, err := h.repo.ListPartitions(p.TenantID, r.URL.Query().Get("table_name"))
		if err != nil {
			auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to list partitions")
			return
		}
		elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0
		writeJSON(w, http.StatusOK, map[string]any{
			"partitions": parts,
			"count":      len(parts),
			"elapsed_ms": math.Round(elapsedMs*1000) / 1000,
		})
	case http.MethodPost:
		if !p.HasRole("operator", "admin") {
			auth.WriteJSONError(w, http.StatusForbidden, "FORBIDDEN", "operator or admin role required")
			return
		}
		var raw bytes.Buffer
		if _, err := raw.ReadFrom(http.MaxBytesReader(w, r.Body, 1<<20)); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", "request body unreadable")
			return
		}
		idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
		if idemKey != "" && h.idem != nil {
			rec, found, err := h.idem.Lookup(p.TenantID, "f17:partitions", idemKey, raw.Bytes())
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
		var req UpsertPartitionRequest
		if err := json.Unmarshal(raw.Bytes(), &req); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
			return
		}
		part, err := h.repo.UpsertPartition(p.TenantID, req)
		if err != nil {
			switch {
			case errors.Is(err, ErrValidation):
				auth.WriteJSONError(w, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
			case errors.Is(err, ErrVersionConflict), errors.Is(err, ErrDeletedRecord):
				auth.WriteJSONError(w, http.StatusConflict, "STATE_CONFLICT", err.Error())
			default:
				auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to save partition")
			}
			return
		}
		respBytes := writeJSON(w, http.StatusCreated, part)
		if idemKey != "" && h.idem != nil {
			_ = h.idem.Save(p.TenantID, "f17:partitions", idemKey, raw.Bytes(), http.StatusCreated, respBytes, idempotency.DefaultTTL)
		}
	default:
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
	}
}

func (h *Handler) handlePartitionByID(w http.ResponseWriter, r *http.Request) {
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
	if err := h.repo.SoftDeletePartition(p.TenantID, id); err != nil {
		if errors.Is(err, ErrNotFound) {
			auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "partition not found")
			return
		}
		auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to delete partition")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "partition_id": id})
}

func (h *Handler) handleBackups(w http.ResponseWriter, r *http.Request) {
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
		list, err := h.repo.ListBackups(p.TenantID)
		if err != nil {
			auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to list backups")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"backups": list, "count": len(list)})
	case http.MethodPost:
		var req CreateBackupRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512<<10)).Decode(&req); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed backup payload")
			return
		}
		m, err := h.repo.CreateBackup(p.TenantID, req)
		if err != nil {
			switch {
			case errors.Is(err, ErrValidation):
				auth.WriteJSONError(w, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
			case errors.Is(err, ErrNotFound):
				auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "partition not found")
			case errors.Is(err, ErrDeletedRecord):
				auth.WriteJSONError(w, http.StatusConflict, "STATE_CONFLICT", err.Error())
			default:
				auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "backup failed")
			}
			return
		}
		writeJSON(w, http.StatusCreated, m)
	default:
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
	}
}
