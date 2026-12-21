package idempotency

import (
	"path/filepath"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestStorePersistenceReplayAndConflict(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "idem.db")
	db, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("bolt.Open failed: %v", err)
	}

	store, err := NewStore(db)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}

	payloadA := []byte(`{"tool":"vpn.status","arg":"eu-west"}`)
	payloadB := []byte(`{"tool":"vpn.status","arg":"us-east"}`)

	if err := store.Save("tenant-1", "f12", "key-1", payloadA, 201, []byte(`{"id":"inv-1"}`), time.Hour); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	// Close and reopen DB to prove real crash-safe disk persistence.
	if err := db.Close(); err != nil {
		t.Fatalf("db.Close failed: %v", err)
	}
	db2, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("reopen failed: %v", err)
	}
	defer func() { _ = db2.Close() }()

	store2, err := NewStore(db2)
	if err != nil {
		t.Fatalf("NewStore after reopen failed: %v", err)
	}

	rec, found, err := store2.Lookup("tenant-1", "f12", "key-1", payloadA)
	if err != nil || !found || rec.StatusCode != 201 {
		t.Fatalf("expected persisted replay hit, got found=%v status=%d err=%v", found, rec.StatusCode, err)
	}

	// Same key + different payload -> 409 ErrConflict
	if _, _, err := store2.Lookup("tenant-1", "f12", "key-1", payloadB); err != ErrConflict {
		t.Fatalf("expected ErrConflict on mismatched payload, got %v", err)
	}

	// Different tenant -> isolated miss
	if _, foundOther, err := store2.Lookup("tenant-2", "f12", "key-1", payloadA); err != nil || foundOther {
		t.Fatalf("expected tenant isolation miss, got found=%v err=%v", foundOther, err)
	}
}
