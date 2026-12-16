package otel

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"time"

	bolt "go.etcd.io/bbolt"
)

const capacity = 1000

var windows = []byte("vipro_vpn_telemetry_slo_windows_f11")
var outbox = []byte("f11.otlp.pending")
var local = []byte("f11.otlp.local")
var binding = []byte("f11.otlp.destination")
var errFull = errors.New("priority trace buffer full")

type observation struct {
	ID                              [16]byte
	End                             int64
	Operation, Outcome              string
	DurationUS, Bytes, Tokens, Cost int64
	Slow, CostAnomaly               bool
}

// Every admitted observation contributes to its minute, even when its
// individual span is not sampled. One database belongs to one enrollment.
type window struct {
	Count, Errors, Slow, CostAnomalies, Sampled uint64
	DurationUS, Bytes, Tokens, Cost             uint64
}

// At light load record all heads. Reduce the head rate as pending work
// grows. Tail rules are independent of the random head decision.
func choose(o observation, depth uint64) bool {
	head := uint64(binary.BigEndian.Uint32(o.ID[:4])) % capacity
	rate := uint64(capacity)
	if depth >= capacity/2 {
		rate = 100
	}
	if depth >= capacity*9/10 {
		rate = 10
	}
	return head < rate || o.priority() || o.Bytes > 0 || o.Tokens > 0
}

func (o observation) priority() bool { return o.Slow || o.CostAnomaly || o.Outcome == "error" }

// A project key identifies the tenant at R07. Never replay a pending
// batch under a changed key or destination, even in the same directory.
func (h *Hook) checkDestination(tx *bolt.Tx, queue *bolt.Bucket) error {
	digest := sha256.Sum256([]byte(h.config.Endpoint + "\x00" + h.config.Token))
	key := []byte("sha256")
	if queue.Sequence() == 0 {
		meta, err := tx.CreateBucketIfNotExists(binding)
		if err != nil {
			return err
		}
		if bytes.Equal(meta.Get(key), digest[:]) {
			return nil
		}
		return meta.Put(key, digest[:])
	}
	if meta := tx.Bucket(binding); meta == nil || !bytes.Equal(meta.Get(key), digest[:]) {
		return errors.New("pending telemetry belongs to a different R07 project")
	}
	return nil
}

// ReserveAI applies backpressure before a metered inference can incur
// costs. Reserve one possible priority event through completion. The
// database writer serializes this counter with ordinary batch admission.
// Reservations are process-local, as are the in-flight requests.
func (h *Hook) ReserveAI() bool {
	return h.db.Update(func(tx *bolt.Tx) error {
		var depth uint64
		if !h.config.LocalOnly {
			if q := tx.Bucket(outbox); q != nil && q.Sequence() != 0 {
				if err := h.checkDestination(tx, q); err != nil {
					return err
				}
				depth = q.Sequence()
			}
		}
		if depth+h.reserved >= capacity {
			return errFull
		}
		h.reserved++
		return nil
	}) == nil
}

// The response acknowledges the entire batch atomically. A retry after
// rejection cannot double-count the earlier items in the same submission.
func (h *Hook) record(events ...observation) (bool, error) {
	now := h.now().UTC()
	name := outbox
	if h.config.LocalOnly {
		name = local
	}
	allSampled := true
	err := h.db.Update(func(tx *bolt.Tx) error {
		if len(events) == 1 && events[0].Operation == "ai.import_tip" && h.reserved > 0 {
			h.reserved--
		}
		limit := uint64(capacity)
		if !h.config.LocalOnly {
			limit -= h.reserved
		}
		queue, err := tx.CreateBucketIfNotExists(name)
		if err != nil {
			return err
		}
		if !h.config.LocalOnly {
			if err := h.checkDestination(tx, queue); err != nil {
				return err
			}
		}
		for _, o := range events {
			rand.Read(o.ID[:])
			o.End = now.UnixNano()
			o.Slow = o.DurationUS >= h.config.SlowMS*1000
			o.CostAnomaly = h.config.CostThreshold > 0 && o.Cost >= h.config.CostThreshold
			sampled := false
			if choose(o, queue.Sequence()) {
				sampled, err = enqueue(queue, o, h.config.LocalOnly, limit)
				// AI usage has already been incurred. Retain its totals even when
				// every pending slot holds a priority span.
				if err != nil && !(errors.Is(err, errFull) && o.Operation == "ai.import_tip") {
					return err
				}
			}
			allSampled = allSampled && sampled
			if err := accumulate(tx, now, o, sampled); err != nil {
				return err
			}
		}
		return nil
	})
	return allSampled && err == nil, err
}

// Sequence is the current depth, changed in the same transaction as the
// bytes. Priority keys sort first and are exported before ordinary spans.
func enqueue(q *bolt.Bucket, o observation, localOnly bool, limit uint64) (bool, error) {
	size := q.Sequence()
	if size >= limit {
		victim, _ := q.Cursor().Seek([]byte{1})
		if victim == nil {
			if !o.priority() {
				return false, nil
			}
			if !localOnly {
				return false, errFull
			}
			victim, _ = q.Cursor().First()
		} else if !o.priority() && !localOnly {
			return false, nil
		}
		if err := q.Delete(victim); err != nil {
			return false, err
		}
		size--
	}
	key := []byte{1}
	if o.priority() {
		key[0] = 0
	}
	key = binary.BigEndian.AppendUint64(key, uint64(o.End))
	key = append(key, o.ID[:]...)
	data, err := json.Marshal(o)
	if err != nil {
		return false, err
	}
	if err := q.Put(key, data); err != nil {
		return false, err
	}
	return true, q.SetSequence(size + 1)
}

func accumulate(tx *bolt.Tx, now time.Time, o observation, sampled bool) error {
	b, err := tx.CreateBucketIfNotExists(windows)
	if err != nil {
		return err
	}
	minute := now.Truncate(time.Minute)
	key := []byte(minute.Format(time.RFC3339) + "/" + o.Operation)
	var w window
	if raw := b.Get(key); raw != nil {
		if err := json.Unmarshal(raw, &w); err != nil {
			return err
		}
	} else {
		cutoff := minute.Add(-59 * time.Minute).Format(time.RFC3339)
		for {
			first, _ := b.Cursor().First()
			if first == nil || string(first) >= cutoff {
				break
			}
			if err := b.Delete(first); err != nil {
				return err
			}
		}
	}
	w.Count++
	if o.Outcome == "error" {
		w.Errors++
	}
	if o.Slow {
		w.Slow++
	}
	if o.CostAnomaly {
		w.CostAnomalies++
	}
	if sampled {
		w.Sampled++
	}
	w.DurationUS += uint64(o.DurationUS)
	w.Bytes += uint64(o.Bytes)
	w.Tokens += uint64(o.Tokens)
	w.Cost += uint64(o.Cost)
	data, err := json.Marshal(w)
	if err != nil {
		return err
	}
	return b.Put(key, data)
}
