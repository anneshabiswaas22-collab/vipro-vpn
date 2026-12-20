// Package f12mcp implements R28-F12: Typed MCP Server & Tool-Schema Contract.
package f12mcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	bolt "go.etcd.io/bbolt"
)

const invocationsBucket = "vipro_vpn_mcp_tool_invocations_f12"

var (
	ErrNotFound        = errors.New("f12: invocation not found")
	ErrVersionConflict = errors.New("f12: optimistic lock version conflict")
	ErrAlreadyDeleted  = errors.New("f12: invocation was soft-deleted and cannot be resurrected")
)

// ApprovalState models the human-in-the-loop approval state machine.
type ApprovalState string

const (
	StatePendingApproval ApprovalState = "pending_approval"
	StateApproved        ApprovalState = "approved"
	StateRejected        ApprovalState = "rejected"
	StateExecuted        ApprovalState = "executed"
)

// Invocation is the persistent record stored in vipro_vpn_mcp_tool_invocations_f12.
type Invocation struct {
	InvocationID     string         `json:"invocation_id"`
	TenantID         string         `json:"tenant_id"`
	ActorID          string         `json:"actor_id"`
	ToolName         string         `json:"tool_name"`
	SchemaVersion    string         `json:"schema_version"`
	Params           map[string]any `json:"params"`
	CapabilityDigest string         `json:"capability_digest"`
	ApprovalState    ApprovalState  `json:"approval_state"`
	ApprovedBy       string         `json:"approved_by,omitempty"`
	CloudEventID     string         `json:"cloudevent_id"`
	Degraded         bool           `json:"degraded"`
	Version          int64          `json:"version"`
	DeletedAt        string         `json:"deleted_at,omitempty"`
	CreatedAt        time.Time      `json:"created_at"`
	UpdatedAt        time.Time      `json:"updated_at"`
}

// Repository provides real ACID bbolt persistence for F12 invocations.
type Repository struct {
	db *bolt.DB
}

// NewRepository initializes the bbolt bucket for F12.
func NewRepository(db *bolt.DB) (*Repository, error) {
	if db == nil {
		return nil, errors.New("f12: db is required")
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists([]byte(invocationsBucket))
		return err
	}); err != nil {
		return nil, err
	}
	return &Repository{db: db}, nil
}

func recordKey(tenantID, invocationID string) []byte {
	return []byte(fmt.Sprintf("%s\x00%s", tenantID, invocationID))
}

// Create persists a new invocation atomically, rejecting resurrection of a soft-deleted ID.
func (r *Repository) Create(inv Invocation) (Invocation, error) {
	now := time.Now().UTC()
	if inv.CreatedAt.IsZero() {
		inv.CreatedAt = now
	}
	inv.UpdatedAt = now
	if inv.Version <= 0 {
		inv.Version = 1
	}
	err := r.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(invocationsBucket))
		k := recordKey(inv.TenantID, inv.InvocationID)
		if existingRaw := b.Get(k); existingRaw != nil {
			var existing Invocation
			if err := json.Unmarshal(existingRaw, &existing); err == nil && existing.DeletedAt != "" {
				return ErrAlreadyDeleted
			}
			return ErrVersionConflict
		}
		raw, err := json.Marshal(inv)
		if err != nil {
			return err
		}
		return b.Put(k, raw)
	})
	return inv, err
}

// Get retrieves an active (non-deleted) invocation strictly scoped to tenantID.
func (r *Repository) Get(tenantID, invocationID string) (Invocation, error) {
	var inv Invocation
	err := r.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket([]byte(invocationsBucket)).Get(recordKey(tenantID, invocationID))
		if raw == nil {
			return ErrNotFound
		}
		if err := json.Unmarshal(raw, &inv); err != nil {
			return err
		}
		if inv.DeletedAt != "" {
			return ErrNotFound
		}
		return nil
	})
	return inv, err
}

// ListByTenant returns all non-deleted invocations belonging to tenantID.
func (r *Repository) ListByTenant(tenantID string) ([]Invocation, error) {
	prefix := []byte(tenantID + "\x00")
	results := make([]Invocation, 0)
	err := r.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket([]byte(invocationsBucket)).Cursor()
		for k, v := c.Seek(prefix); k != nil && len(k) >= len(prefix) && string(k[:len(prefix)]) == string(prefix); k, v = c.Next() {
			var inv Invocation
			if err := json.Unmarshal(v, &inv); err != nil {
				return err
			}
			if inv.DeletedAt == "" {
				results = append(results, inv)
			}
		}
		return nil
	})
	return results, err
}

// TransitionState updates approval state using optimistic locking (expectedVersion -> 409 on mismatch).
func (r *Repository) TransitionState(tenantID, invocationID string, expectedVersion int64, nextState ApprovalState, approver string) (Invocation, error) {
	var updated Invocation
	err := r.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(invocationsBucket))
		k := recordKey(tenantID, invocationID)
		raw := b.Get(k)
		if raw == nil {
			return ErrNotFound
		}
		if err := json.Unmarshal(raw, &updated); err != nil {
			return err
		}
		if updated.DeletedAt != "" {
			return ErrAlreadyDeleted
		}
		if updated.Version != expectedVersion {
			return ErrVersionConflict
		}
		updated.ApprovalState = nextState
		updated.ApprovedBy = approver
		updated.Version++
		updated.UpdatedAt = time.Now().UTC()
		out, err := json.Marshal(updated)
		if err != nil {
			return err
		}
		return b.Put(k, out)
	})
	return updated, err
}

// SoftDelete marks an invocation deleted so its ID can never be resurrected.
func (r *Repository) SoftDelete(tenantID, invocationID string) error {
	return r.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(invocationsBucket))
		k := recordKey(tenantID, invocationID)
		raw := b.Get(k)
		if raw == nil {
			return ErrNotFound
		}
		var inv Invocation
		if err := json.Unmarshal(raw, &inv); err != nil {
			return err
		}
		if inv.DeletedAt != "" {
			return ErrNotFound
		}
		inv.DeletedAt = time.Now().UTC().Format(time.RFC3339Nano)
		inv.Version++
		inv.UpdatedAt = time.Now().UTC()
		out, err := json.Marshal(inv)
		if err != nil {
			return err
		}
		return b.Put(k, out)
	})
}
