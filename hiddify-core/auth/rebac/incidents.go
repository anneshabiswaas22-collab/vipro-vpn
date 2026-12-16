package rebac

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/hiddify/hiddify-core/auth/rebac/contract"
	bolt "go.etcd.io/bbolt"
)

const eventType = "com.aether.r28.r22_authzed_rebac_tenant_isolation.v1"

var incidents = []byte("vipro_vpn_reliability_incidents_f09")
var pending = []byte("outbox")

type journal struct {
	db     *bolt.DB
	sink   string
	tenant string
}

func openJournal(path, sink, tenant string) (*journal, error) {
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	// A reused directory must never forward the previous tenant's outbox.
	err = db.Update(func(tx *bolt.Tx) error {
		meta, err := tx.CreateBucketIfNotExists([]byte("enrollment"))
		if err != nil {
			return err
		}
		key := []byte("tenant")
		if prior := meta.Get(key); prior != nil && string(prior) != tenant {
			return errors.New("incident journal belongs to another tenant")
		}
		return meta.Put(key, []byte(tenant))
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	return &journal{db: db, sink: sink, tenant: tenant}, nil
}

// Keep a bounded local history. Pending deliveries survive rotation and
// process restarts. Under sustained backpressure, never evict unacked events.
func (j *journal) record(q request, d decision) error {
	data, err := json.Marshal(map[string]any{
		"specversion": "1.0", "type": eventType, "id": d.ID, "source": "/vipro-vpn/rebac/" + j.tenant,
		"time": time.Now().UTC(), "data": map[string]any{"action": q.Action, "code": d.Code,
			"degraded_fallback_used": d.Degraded, "correlation_id": d.ID},
	})
	if err != nil {
		return err
	}
	return j.db.Update(func(tx *bolt.Tx) error {
		history, err := tx.CreateBucketIfNotExists(incidents)
		if err != nil {
			return err
		}
		key, err := history.NextSequence()
		if err != nil {
			return err
		}
		if key > 1000 {
			if err := history.Delete(sequence(key - 1000)); err != nil {
				return err
			}
		}
		if err := history.Put(sequence(key), data); err != nil {
			return err
		}
		if j.sink == "" {
			return nil
		}
		out, err := tx.CreateBucketIfNotExists(pending)
		if err != nil {
			return err
		}
		if out.Stats().KeyN >= 1000 {
			return errors.New("incident outbox full")
		}
		return out.Put(sequence(key), data)
	})
}

func sequence(key uint64) []byte {
	return binary.BigEndian.AppendUint64(nil, key)
}

// replayOne holds no database transaction while doing I/O. Reusing the
// CloudEvent ID lets the receiver deduplicate a crash between POST and ack.
func (j *journal) replayOne(ctx context.Context, c *http.Client, token string) bool {
	var key, data []byte
	err := j.db.View(func(tx *bolt.Tx) error {
		if b := tx.Bucket(pending); b != nil {
			k, v := b.Cursor().First()
			key, data = bytes.Clone(k), bytes.Clone(v)
		}
		return nil
	})
	if err != nil || key == nil {
		return false
	}
	var event struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(data, &event) != nil {
		return false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, j.sink, bytes.NewReader(data))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/cloudevents+json")
	req.Header.Set("Idempotency-Key", event.ID)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false
	}
	return j.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(pending).Delete(key) }) == nil
}

func (j *journal) replay(ctx context.Context, c *http.Client, token string) {
	ticker := time.NewTicker(contract.Timeout)
	defer ticker.Stop()
	for {
		for ctx.Err() == nil && j.replayOne(ctx, c, token) {
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
