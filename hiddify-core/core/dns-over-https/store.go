package shield

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	bolt "go.etcd.io/bbolt"
)

var (
	jobs = []byte(entity)
	due  = []byte("scheduled")
	meta = []byte("metadata")
)

type tenant struct {
	db       *bolt.DB
	config   Account
	secret   []byte
	client   *http.Client
	active   atomic.Pointer[policy]
	targets  map[string]*delivery
	schedule signal
	// Publish the durable receipt and live DNS policy together. Receipt
	// readers take the read lock before their database transaction. DNS
	// requests only load active and never wait for disk I/O.
	mu      sync.RWMutex
	changed chan struct{}
}

type signal chan struct{}

func (s signal) wake() {
	select {
	case s <- struct{}{}:
	default:
	}
}

func (t *tenant) notify() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.notifyLocked()
}

func (t *tenant) notifyLocked() {
	close(t.changed)
	t.changed = make(chan struct{})
}

// The database is private to this tenant. Bind every stored value to the
// tenant, bucket and key, including the pointer to the last applied policy.
func (t *tenant) seal(bucket, key []byte, raw []byte) []byte {
	m := hmac.New(sha256.New, t.secret)
	m.Write([]byte(t.config.Tenant + "\n"))
	m.Write(bucket)
	m.Write([]byte{0})
	m.Write(key)
	m.Write([]byte{0})
	m.Write(raw)
	return m.Sum(nil)
}

func (t *tenant) put(tx *bolt.Tx, bucket, key []byte, v any) error {
	raw := encode(v)
	return tx.Bucket(bucket).Put(key, append(t.seal(bucket, key, raw), raw...))
}

func (t *tenant) get(tx *bolt.Tx, bucket, key []byte, v any) error {
	record := tx.Bucket(bucket).Get(key)
	if record == nil {
		return errMissing
	}
	if len(record) <= sha256.Size {
		return errIntegrity
	}
	raw := record[sha256.Size:]
	if !hmac.Equal(record[:sha256.Size], t.seal(bucket, key, raw)) || json.Unmarshal(raw, v) != nil {
		return errIntegrity
	}
	return nil
}

func (t *tenant) load(tx *bolt.Tx, id string) (*job, error) {
	var j job
	if err := t.get(tx, jobs, []byte(id), &j); err != nil {
		return nil, err
	}
	if j.ID != id || len(j.Events) == 0 {
		return nil, errIntegrity
	}
	return &j, nil
}

func (t *tenant) init() error {
	return t.db.Update(func(tx *bolt.Tx) error {
		for _, bucket := range [][]byte{jobs, due, meta} {
			if _, err := tx.CreateBucketIfNotExists(bucket); err != nil {
				return err
			}
		}
		for _, target := range t.targets {
			if _, err := tx.CreateBucketIfNotExists(target.queue); err != nil {
				return err
			}
		}
		// Never silently strand notifications when changing the catalog.
		err := tx.ForEach(func(name []byte, b *bolt.Bucket) error {
			if len(name) > 4 && string(name[:4]) == "out/" && t.targets[string(name[4:])] == nil {
				if k, _ := b.Cursor().First(); k != nil {
					return errConflict
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		var id string
		err = t.get(tx, meta, []byte("active"), &id)
		if err == errMissing && tx.Bucket(jobs).Sequence() == 0 {
			return t.put(tx, meta, []byte("active"), "")
		}
		if err != nil || id == "" {
			return err
		}
		j, err := t.load(tx, id)
		if err != nil {
			return err
		}
		t.active.Store(compile(j.ID, j.Request))
		return nil
	})
}

// The sequence breaks ties in acceptance order even across a restart.
func queueKey(at int64, order uint64) []byte {
	key := binary.BigEndian.AppendUint64(nil, uint64(at))
	return binary.BigEndian.AppendUint64(key, order)
}

func (t *tenant) submit(key string, r Request) (*job, bool, error) {
	if len(key) == 0 || len(key) > 128 || r.normalize() != nil {
		return nil, false, ErrInvalid
	}
	for _, c := range key {
		if c < '!' || c > '~' || c == ',' {
			return nil, false, ErrInvalid
		}
	}
	id := hex.EncodeToString(mac(t.secret, []byte(entity+"\n"+t.config.Tenant+"\n"+key)))
	hash := digest(encode(r))
	var j *job
	var fresh bool
	// An idempotent resubmission may return an applied receipt.
	t.mu.RLock()
	defer t.mu.RUnlock()
	err := t.db.Update(func(tx *bolt.Tx) error {
		previous, err := t.load(tx, id)
		if err == nil {
			if previous.Digest != hash {
				return errConflict
			}
			j = previous
			return nil
		}
		if err != errMissing {
			return err
		}
		now := time.Now().UnixMilli()
		at := r.AtMS
		if at == 0 {
			at = now
		}
		if at < now-60_000 || at > now+365*24*60*60*1000 {
			return ErrInvalid
		}
		// A late submission is due now. It cannot jump ahead of a
		// previously accepted schedule by specifying an earlier time.
		at = max(at, now)
		order, err := tx.Bucket(jobs).NextSequence()
		if err != nil {
			return err
		}
		j = &job{Receipt: Receipt{ID: id, Version: Version, DueMS: at, Digest: hash}, Request: r, Order: order}
		if r.Target != "" {
			d := t.targets[r.Target]
			if d == nil {
				return ErrInvalid
			}
			j.TargetHash = d.fingerprint
		}
		j.advance("scheduled", now, false, 0, 0)
		if err := t.put(tx, jobs, []byte(id), j); err != nil {
			return err
		}
		fresh = true
		return t.put(tx, due, queueKey(at, order), id)
	})
	if err != nil {
		return nil, false, err
	}
	if fresh {
		t.schedule.wake()
	}
	return j, fresh, nil
}

func (t *tenant) watch(id string) (*job, <-chan struct{}, error) {
	// Subscribe before reading so an update cannot slip between the two.
	t.mu.RLock()
	defer t.mu.RUnlock()
	ch := t.changed
	var j *job
	err := t.db.View(func(tx *bolt.Tx) error {
		var err error
		j, err = t.load(tx, id)
		return err
	})
	return j, ch, err
}

func (t *tenant) cancel(id string) (*job, error) {
	var j *job
	err := t.db.Update(func(tx *bolt.Tx) error {
		var err error
		j, err = t.load(tx, id)
		if err != nil {
			return err
		}
		if j.last().Status == "cancelled" {
			return nil
		}
		if j.last().Status != "scheduled" {
			return errConflict
		}
		if err := tx.Bucket(due).Delete(queueKey(j.DueMS, j.Order)); err != nil {
			return err
		}
		j.advance("cancelled", time.Now().UnixMilli(), false, 0, 0)
		return t.put(tx, jobs, []byte(id), j)
	})
	if err == nil {
		t.notify()
		t.schedule.wake()
	}
	return j, err
}

func (t *tenant) first(bucket []byte) (*job, int64, error) {
	var j *job
	var at int64
	// A webhook must not advertise an application still being published.
	t.mu.RLock()
	defer t.mu.RUnlock()
	err := t.db.View(func(tx *bolt.Tx) error {
		k, _ := tx.Bucket(bucket).Cursor().First()
		if k == nil {
			return nil
		}
		if len(k) != 16 {
			return errIntegrity
		}
		var id string
		if err := t.get(tx, bucket, k, &id); err != nil {
			return err
		}
		at = int64(binary.BigEndian.Uint64(k))
		if at > time.Now().UnixMilli() {
			return nil
		}
		var err error
		j, err = t.load(tx, id)
		if err != nil {
			return err
		}
		if j.Order != binary.BigEndian.Uint64(k[8:]) {
			return errIntegrity
		}
		return nil
	})
	return j, at, err
}

// Apply and enqueue the notification in one durable transaction. Delivery
// retries never execute the policy change a second time.
func (t *tenant) apply(_ context.Context) (int64, error) {
	j, at, err := t.first(due)
	if err != nil || j == nil {
		return at, err
	}
	p := compile(j.ID, j.Request)
	d := t.targets[j.Request.Target]
	degraded := t.degraded()
	applied := false
	t.mu.Lock()
	defer t.mu.Unlock()
	err = t.db.Update(func(tx *bolt.Tx) error {
		k := queueKey(at, j.Order)
		if tx.Bucket(due).Get(k) == nil {
			return nil
		} // cancellation won
		if j.last().Status != "scheduled" || at != j.DueMS {
			return errIntegrity
		}
		if err := tx.Bucket(due).Delete(k); err != nil {
			return err
		}
		now := time.Now().UnixMilli()
		j.advance("applied", now, degraded, 0, 0)
		if err := t.put(tx, meta, []byte("active"), j.ID); err != nil {
			return err
		}
		if j.Request.Target != "" {
			if d == nil || d.fingerprint != j.TargetHash {
				j.advance("failed", now, degraded, 0, 0)
			} else if err := t.put(tx, d.queue, queueKey(now, j.Order), j.ID); err != nil {
				return err
			}
		}
		applied = true
		return t.put(tx, jobs, []byte(j.ID), j)
	})
	if err == nil && applied {
		t.active.Store(p)
		t.notifyLocked()
		if d != nil {
			d.wake()
		}
	}
	return time.Now().UnixMilli(), err
}

// A worker sleeps until the next durable deadline or a new earlier job.
// Each tenant and each destination gets an independent worker.
func (s signal) run(ctx context.Context, step func(context.Context) (int64, error)) error {
	for ctx.Err() == nil {
		at, err := step(ctx)
		if err != nil {
			return err
		}
		var timer <-chan time.Time
		if at != 0 {
			delay := time.Until(time.UnixMilli(at))
			if delay <= 0 {
				continue
			}
			timer = time.After(delay)
		}
		select {
		case <-ctx.Done():
		case <-s:
		case <-timer:
		}
	}
	return nil
}
