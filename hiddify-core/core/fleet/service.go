package fleet

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync/atomic"
	"time"

	"github.com/hiddify/hiddify-core/core/fleet/policy"
	bolt "go.etcd.io/bbolt"
)

var (
	root         = []byte("vipro_vpn_core_f08_state_f08")
	errCorrupt   = errors.New("invalid fleet checkpoint")
	errConflict  = errors.New("key, revision or pending rollout conflicts")
	errNotFound  = errors.New("unknown job or policy")
	errForbidden = errors.New("device capability not granted")
)

type Job struct {
	ID       string           `json:"id"`
	TenantID string           `json:"tenant_id"`
	KeyHash  string           `json:"idempotency_key_sha256"`
	Request  policy.Request   `json:"payload_json"`
	HookHash string           `json:"hook_sha256"`
	Status   string           `json:"status"`
	Document *policy.Document `json:"document,omitempty"`
	Events   []Event          `json:"events"`
}

type Event struct {
	Sequence      int    `json:"sequence"`
	Status        string `json:"status"`
	AuditChecksum string `json:"audit_checksum"`
}

// Each transition authenticates the previous events, input and resulting
// document. The key is domain separated from Ed25519 signatures.
func (a *account) checksum(j Job) string {
	body, _ := json.Marshal(j)
	mac := hmac.New(sha256.New, a.key.Seed())
	mac.Write(root)
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func (a *account) save(b *bolt.Bucket, j *Job, status string) error {
	j.Status = status
	j.Events = append(j.Events, Event{len(j.Events) + 1, status, a.checksum(*j)})
	body, err := json.Marshal(j)
	if err != nil {
		return err
	}
	return b.Put([]byte(j.ID), body)
}

func (a *account) read(b *bolt.Bucket, id string) (Job, error) {
	var j Job
	body := b.Get([]byte(id))
	if len(id) != 64 || body == nil {
		return j, errNotFound
	}
	if json.Unmarshal(body, &j) != nil || j.ID != id || j.TenantID != a.id ||
		j.ID != digest([]byte(a.id+"/"+j.KeyHash)) || !j.Request.Valid() || len(j.Events) < 1 || len(j.Events) > 3 {
		return Job{}, errCorrupt
	}
	events, status, doc := j.Events, j.Status, j.Document
	j.Events = nil
	j.Document = nil
	for i, e := range events {
		j.Status = e.Status
		if i == len(events)-1 {
			j.Document = doc
		}
		if e.Sequence != i+1 || !hmac.Equal([]byte(e.AuditChecksum), []byte(a.checksum(j))) {
			return Job{}, errCorrupt
		}
		j.Events = events[:i+1]
	}
	if j.Status != status {
		return Job{}, errCorrupt
	}
	return j, nil
}

type task struct {
	account *account
	id      string
}

type Service struct {
	db          *bolt.DB
	credentials map[string]principal
	accounts    map[string]*account
	hook        Hook
	queue       chan task
	cancel      context.CancelFunc
	done        chan struct{}
	failed      atomic.Bool
}

func (a *account) bucket(tx *bolt.Tx) *bolt.Bucket {
	return tx.Bucket(root).Bucket([]byte(a.id))
}

// Open restores one durable queue slot per device. A single bounded scheduler
// executes outside of write transactions, so policy reads never wait on WASM.
func Open(path string, cfg Config, hook Hook) (*Service, error) {
	s := &Service{credentials: make(map[string]principal), accounts: make(map[string]*account), hook: hook, done: make(chan struct{})}
	if err := s.configure(cfg); err != nil {
		return nil, err
	}
	n := 0
	for _, a := range s.accounts {
		n += len(a.devices)
	}
	s.queue = make(chan task, n)
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	s.db = db
	err = db.Update(func(tx *bolt.Tx) error {
		top, err := tx.CreateBucketIfNotExists(root)
		if err != nil {
			return err
		}
		for _, a := range s.accounts {
			b, err := top.CreateBucketIfNotExists([]byte(a.id))
			if err != nil {
				return err
			}
			for device := range a.devices {
				if id := b.Get([]byte("pending/" + device)); id != nil {
					j, err := a.read(b, string(id))
					if err != nil || j.Request.DeviceID != device || j.terminal() {
						return errCorrupt
					}
					s.queue <- task{a, j.ID}
				}
			}
		}
		return nil
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	go s.run(ctx)
	return s, nil
}

func (s *Service) Close() error {
	s.cancel()
	<-s.done
	return s.db.Close()
}

func (s *Service) run(ctx context.Context) {
	defer close(s.done)
	for {
		select {
		case <-ctx.Done():
			return
		case work := <-s.queue:
			if err := s.execute(ctx, work); err != nil {
				// Don't accept further writes if the DB cannot commit. The
				// pending slot survives and is verified again on startup.
				s.failed.Store(true)
				return
			}
		}
	}
}

func (s *Service) submit(a *account, key string, r policy.Request) (Job, bool, error) {
	if !a.permits(r) {
		return Job{}, false, errForbidden
	}
	hash := digest([]byte(key))
	id := digest([]byte(a.id + "/" + hash))
	j := Job{ID: id, TenantID: a.id, KeyHash: hash, Request: r, HookHash: digest(a.hook)}
	created := false
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := a.bucket(tx)
		if b.Get([]byte(id)) != nil {
			previous, err := a.read(b, id)
			if err != nil {
				return err
			}
			if previous.Request != r {
				return errConflict
			}
			j = previous
			return nil
		}
		pending := []byte("pending/" + r.DeviceID)
		if b.Get(pending) != nil {
			return errConflict
		}
		if current := b.Get([]byte("current/" + r.DeviceID)); current != nil {
			active, err := a.read(b, string(current))
			if err != nil || active.Request.DeviceID != r.DeviceID || active.Document == nil {
				return errCorrupt
			}
			if r.Revision <= active.Request.Revision {
				return errConflict
			}
		}
		if err := a.save(b, &j, "queued"); err != nil {
			return err
		}
		created = true
		return b.Put(pending, []byte(id))
	})
	if err == nil && created {
		// One outstanding job per device bounds the queue even on shutdown.
		s.queue <- task{a, id}
	}
	return j, created, err
}

func (j Job) terminal() bool { return j.Status != "queued" && j.Status != "evaluating" }

func (s *Service) execute(ctx context.Context, work task) error {
	a := work.account
	var j Job
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := a.bucket(tx)
		var err error
		j, err = a.read(b, work.id)
		if err != nil || j.terminal() || string(b.Get([]byte("pending/"+j.Request.DeviceID))) != j.ID {
			return errCorrupt
		}
		// Resume a job interrupted between evaluation and commit.
		if j.Status == "evaluating" {
			return nil
		}
		return a.save(b, &j, "evaluating")
	})
	if err != nil {
		return err
	}
	status := "published"
	r := j.Request
	vote := byte(1)
	if !a.permits(r) || digest(a.hook) != j.HookHash {
		status = "denied"
	} else if len(a.hook) > 0 {
		limit, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
		vote, err = s.hook(limit, a.hook, r.Mode == "router", r.AllowLAN)
		if err != nil || limit.Err() != nil || vote > 2 {
			status = "hook_failed"
		} else if vote == 0 {
			status = "denied"
		}
		cancel()
	}
	if ctx.Err() != nil {
		return nil
	}
	if status == "published" {
		doc := a.document(r, vote == 1)
		j.Document = &doc
		if doc.Degraded {
			status = "degraded"
		}
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		b := a.bucket(tx)
		pending := []byte("pending/" + r.DeviceID)
		if string(b.Get(pending)) != j.ID {
			return errCorrupt
		}
		if err := a.save(b, &j, status); err != nil {
			return err
		}
		if j.Document != nil {
			if err := b.Put([]byte("current/"+r.DeviceID), []byte(j.ID)); err != nil {
				return err
			}
		}
		return b.Delete(pending)
	})
}

func (s *Service) lookup(a *account, id string) (Job, error) {
	var j Job
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		j, err = a.read(a.bucket(tx), id)
		return err
	})
	return j, err
}

// current only accepts the device identity bound to the bearer token.
func (s *Service) current(p principal) (policy.Document, error) {
	var j Job
	a := p.tenant
	err := s.db.View(func(tx *bolt.Tx) error {
		b := a.bucket(tx)
		id := b.Get([]byte("current/" + p.device))
		if id == nil {
			return errNotFound
		}
		var err error
		j, err = a.read(b, string(id))
		if err != nil || j.Request.DeviceID != p.device || j.Document == nil {
			return errCorrupt
		}
		return nil
	})
	if err != nil {
		return policy.Document{}, err
	}
	if !a.permits(j.Request) || digest(a.hook) != j.HookHash {
		return policy.Document{}, errForbidden
	}
	doc := *j.Document
	if !doc.Degraded && !a.healthy() {
		doc.AllowLAN = false
		doc.Degraded = true
		doc = doc.Policy.Sign(a.key)
	}
	return doc, nil
}
