package automated

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

const (
	maxTail     = 64
	maxSessions = 128
)

// A checkpoint holds an ordered snapshot and at most one window of deltas.
// Receipts have independent lifetimes so compaction cannot reapply a write.
type checkpoint struct {
	Base Snapshot `json:"base"`
	Tail []Change `json:"tail"`
}

type room struct {
	checkpoint
	current   Snapshot
	listeners map[chan struct{}]struct{}
}

type Service struct {
	mu    sync.Mutex
	db    *leveldb.DB
	rooms map[string]*room
	done  chan struct{}
}

func Open(dir string) (*Service, error) {
	if dir == "" {
		return nil, ErrInvalid
	}
	path := filepath.Join(dir, "connection-state")
	if err := os.MkdirAll(path, 0700); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(path); err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, ErrInvalid
	}
	db, err := leveldb.OpenFile(path, &opt.Options{Strict: opt.StrictAll})
	if err != nil {
		return nil, ErrUnavailable
	}
	return &Service{db: db, rooms: make(map[string]*room), done: make(chan struct{})}, nil
}

func (s *Service) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil
	}
	close(s.done)
	db := s.db
	s.db = nil
	return db.Close()
}

// Bind each value to its storage key. These checks detect corruption, not
// malicious changes by someone who can rewrite the private database.
func put(batch *leveldb.Batch, key string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return ErrUnavailable
	}
	sum := sha256.Sum256(append([]byte(key), data...))
	batch.Put([]byte(key), append(sum[:], data...))
	return nil
}

func (s *Service) read(key string, dst any) (bool, error) {
	data, err := s.db.Get([]byte(key), nil)
	if err == leveldb.ErrNotFound {
		return false, nil
	}
	if err != nil || len(data) <= sha256.Size {
		return false, ErrUnavailable
	}
	raw := data[sha256.Size:]
	sum := sha256.Sum256(append([]byte(key), raw...))
	if !bytes.Equal(data[:sha256.Size], sum[:]) || json.Unmarshal(raw, dst) != nil {
		return false, ErrUnavailable
	}
	return true, nil
}

// All room operations run under mu. Only durable state is visible to readers.
func (s *Service) load(tenant string) (*room, error) {
	if s.db == nil {
		return nil, ErrUnavailable
	}
	if !identifier.MatchString(tenant) {
		return nil, ErrInvalid
	}
	if r := s.rooms[tenant]; r != nil {
		return r, nil
	}
	r := &room{listeners: make(map[chan struct{}]struct{})}
	found, err := s.read("state/"+tenant, &r.checkpoint)
	if err != nil {
		return nil, err
	}
	if !found {
		r.Base = initial(tenant)
	}
	if r.Base.Version != Version || r.Base.StateDigest != checksum(Version, r.Base.Groups) || len(r.Tail) > maxTail {
		return nil, ErrUnavailable
	}
	r.current = r.Base
	for _, change := range r.Tail {
		next, status, err := r.current.merge(change.Entry)
		if err != nil || status != "applied" || change.Previous != r.current.AuditChecksum || change.Head != next.Head {
			return nil, ErrUnavailable
		}
		r.current = next
	}
	// A positive observation from a previous process is never evidence that
	// this process has a working core connection.
	if i, ok := r.current.index(localCore); ok && r.current.Groups[i].State != Unavailable {
		if err := s.observe(tenant, r, Unavailable); err != nil {
			return nil, err
		}
	}
	// A reporter may have disappeared during the outage. Invalidate only
	// positive reports, using the failure tie-break at the same clock. A
	// replay cannot revive a group, and the writer's next tick can.
	// The room isn't visible yet. Commit the whole recovery in one batch.
	changed := false
	for _, prior := range r.current.Groups {
		if !prior.Available || prior.Group == localCore {
			continue
		}
		e, err := (Update{Version, prior.Group, prior.Clock, Unavailable}).entry(prior.Source)
		if err != nil {
			return nil, ErrUnavailable
		}
		next, status, err := r.current.merge(e)
		if err != nil || status != "applied" {
			return nil, ErrUnavailable
		}
		r.checkpoint = r.advance(next, e)
		r.current = next
		changed = true
	}
	if changed {
		var batch leveldb.Batch
		if put(&batch, "state/"+tenant, r.checkpoint) != nil || s.db.Write(&batch, &opt.WriteOptions{Sync: true}) != nil {
			return nil, ErrUnavailable
		}
	}
	s.rooms[tenant] = r
	return r, nil
}

func (s *Service) Snapshot(tenant string) (Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.load(tenant)
	if err != nil {
		return Snapshot{}, err
	}
	snap := r.current
	snap.Groups = slices.Clone(snap.Groups)
	return snap, nil
}

type storedReceipt struct {
	Fingerprint string  `json:"fingerprint"`
	Result      Receipt `json:"result"`
}

func validKey(key string) bool {
	if len(key) == 0 || len(key) > 128 {
		return false
	}
	for _, c := range key {
		if c < '!' || c > '~' {
			return false
		}
	}
	return true
}

// Apply either commits the update and receipt together or returns the
// original receipt. A stale delta is acknowledged without a new revision.
func (s *Service) Apply(ctx context.Context, tenant, source, key string, u Update) (Receipt, error) {
	if !validKey(key) || u.Group == localCore || source == localCore {
		return Receipt{}, ErrInvalid
	}
	e, err := u.entry(source)
	if err != nil {
		return Receipt{}, err
	}
	id := checksum(tenant, key)
	fingerprint := checksum(Version, e)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return Receipt{}, err
	}
	r, err := s.load(tenant)
	if err != nil {
		return Receipt{}, err
	}
	var saved storedReceipt
	found, err := s.read("request/"+id, &saved)
	if err != nil {
		return Receipt{}, err
	}
	if found {
		if saved.Fingerprint != fingerprint {
			return Receipt{}, ErrConflict
		}
		return saved.Result, nil
	}
	next, status, err := r.current.merge(e)
	if err != nil {
		return Receipt{}, err
	}
	result := Receipt{ID: id, Status: status, Head: next.Head}
	var batch leveldb.Batch
	if err := put(&batch, "request/"+id, storedReceipt{fingerprint, result}); err != nil {
		return Receipt{}, err
	}
	if err := s.commit(tenant, r, &batch, next, e); err != nil {
		return Receipt{}, err
	}
	return result, nil
}

// ObserveCore records only the local lifecycle enum. Neither the message
// text nor any profile data is passed to the synchronization service.
func (s *Service) ObserveCore(tenant, state string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.load(tenant)
	if err != nil {
		return err
	}
	return s.observe(tenant, r, state)
}

func (s *Service) observe(tenant string, r *room, state string) error {
	clock := uint64(1)
	if i, ok := r.current.index(localCore); ok {
		if r.current.Groups[i].State == state {
			return nil
		}
		clock = r.current.Groups[i].Clock + 1
	}
	e, err := (Update{Version, localCore, clock, state}).entry(localCore)
	if err != nil {
		return err
	}
	next, _, err := r.current.merge(e)
	if err != nil {
		return err
	}
	return s.commit(tenant, r, new(leveldb.Batch), next, e)
}

func (r *room) advance(next Snapshot, e Entry) checkpoint {
	cp := r.checkpoint
	if len(cp.Tail) == maxTail {
		cp = checkpoint{Base: r.current}
	}
	cp.Tail = append(cp.Tail, Change{Head: next.Head, Previous: r.current.AuditChecksum, Entry: e})
	return cp
}

func (s *Service) commit(tenant string, r *room, batch *leveldb.Batch, next Snapshot, e Entry) error {
	changed := next.Revision != r.current.Revision
	cp := r.checkpoint
	if changed {
		cp = r.advance(next, e)
		if err := put(batch, "state/"+tenant, cp); err != nil {
			return err
		}
	}
	if err := s.db.Write(batch, &opt.WriteOptions{Sync: true}); err != nil {
		return ErrUnavailable
	}
	if changed {
		r.checkpoint, r.current = cp, next
		// Slow consumers use their cursor to catch up, never an unbounded queue.
		for wake := range r.listeners {
			select {
			case wake <- struct{}{}:
			default:
			}
		}
	}
	return nil
}
