// Package idempotency implements a bbolt-backed persistent Idempotency-Key store
// with tenant scoping and SHA-256 request fingerprint collision detection (409).
package idempotency

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	vcrypto "github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	bolt "go.etcd.io/bbolt"
)

const bucketName = "vipro_idempotency_keys"

var (
	ErrConflict    = errors.New("idempotency: key reused with different request payload")
	ErrEmptyKey    = errors.New("idempotency: key must be non-empty")
	ErrEmptyTenant = errors.New("idempotency: tenant_id must be non-empty")
	ErrEmptyScope  = errors.New("idempotency: scope must be non-empty")
	DefaultTTL     = 24 * time.Hour
)

// Record represents a persisted idempotent execution outcome.
type Record struct {
	TenantID      string    `json:"tenant_id"`
	Scope         string    `json:"scope"`
	Key           string    `json:"key"`
	RequestSHA256 string    `json:"request_sha256"`
	StatusCode    int       `json:"status_code"`
	ResponseBody  []byte    `json:"response_body"`
	CreatedAt     time.Time `json:"created_at"`
	ExpiresAt     time.Time `json:"expires_at"`
}

// Store persists idempotency keys in bbolt.
type Store struct {
	db  *bolt.DB
	now func() time.Time
}

// NewStore opens or creates the idempotency bucket in db.
func NewStore(db *bolt.DB) (*Store, error) {
	if db == nil {
		return nil, errors.New("idempotency: db is required")
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists([]byte(bucketName))
		return err
	}); err != nil {
		return nil, err
	}
	return &Store{db: db, now: time.Now}, nil
}

func compositeKey(tenantID, scope, key string) []byte {
	return []byte(fmt.Sprintf("%s\x00%s\x00%s", tenantID, scope, key))
}

// Lookup checks whether an idempotency key already exists for (tenantID, scope).
// Returns (record, true, nil) on exact fingerprint match, ErrConflict on payload mismatch,
// or (zero, false, nil) if not found or expired.
func (s *Store) Lookup(tenantID, scope, key string, payload []byte) (Record, bool, error) {
	if tenantID == "" {
		return Record{}, false, ErrEmptyTenant
	}
	if scope == "" {
		return Record{}, false, ErrEmptyScope
	}
	if key == "" {
		return Record{}, false, ErrEmptyKey
	}
	fp := vcrypto.SHA256Hex(payload)
	var rec Record
	found := false
	err := s.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket([]byte(bucketName)).Get(compositeKey(tenantID, scope, key))
		if raw == nil {
			return nil
		}
		if err := json.Unmarshal(raw, &rec); err != nil {
			return err
		}
		if !rec.ExpiresAt.IsZero() && s.now().UTC().After(rec.ExpiresAt) {
			return nil
		}
		found = true
		return nil
	})
	if err != nil {
		return Record{}, false, err
	}
	if !found {
		return Record{}, false, nil
	}
	if !vcrypto.ConstantTimeEqual([]byte(rec.RequestSHA256), []byte(fp)) {
		return Record{}, false, ErrConflict
	}
	return rec, true, nil
}

// Save stores a new idempotency record atomically, rejecting conflicting fingerprints with ErrConflict.
func (s *Store) Save(tenantID, scope, key string, payload []byte, statusCode int, responseBody []byte, ttl time.Duration) error {
	if tenantID == "" {
		return ErrEmptyTenant
	}
	if scope == "" {
		return ErrEmptyScope
	}
	if key == "" {
		return ErrEmptyKey
	}
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	fp := vcrypto.SHA256Hex(payload)
	now := s.now().UTC()
	ck := compositeKey(tenantID, scope, key)
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketName))
		if existingRaw := b.Get(ck); existingRaw != nil {
			var existing Record
			if err := json.Unmarshal(existingRaw, &existing); err == nil {
				if existing.ExpiresAt.IsZero() || !now.After(existing.ExpiresAt) {
					if !vcrypto.ConstantTimeEqual([]byte(existing.RequestSHA256), []byte(fp)) {
						return ErrConflict
					}
					return nil
				}
			}
		}
		rec := Record{
			TenantID:      tenantID,
			Scope:         scope,
			Key:           key,
			RequestSHA256: fp,
			StatusCode:    statusCode,
			ResponseBody:  append([]byte(nil), responseBody...),
			CreatedAt:     now,
			ExpiresAt:     now.Add(ttl),
		}
		encoded, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		return b.Put(ck, encoded)
	})
}
