package zerotrust

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

func openStore(dir string) (*leveldb.DB, error) {
	path := filepath.Join(dir, "split-jobs")
	for _, d := range []string{dir, path} {
		if os.MkdirAll(d, 0700) != nil {
			return nil, ErrUnavailable
		}
		info, err := os.Lstat(d)
		if err != nil || !info.IsDir() || (d == path && runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
			return nil, ErrInvalid
		}
	}
	db, err := leveldb.OpenFile(path, &opt.Options{Strict: opt.StrictAll})
	if err != nil {
		return nil, ErrUnavailable
	}
	return db, nil
}

// Inputs are visible ASCII identifiers or controlled status names. A NUL
// separator keeps each component unambiguous without storing tenant keys.
func digest(parts ...string) string {
	h := sha256.New()
	for _, part := range parts {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// The input and all progress for a job occupy one atomic LevelDB record.
type checkpoint struct {
	Input  Plan  `json:"input"`
	Events []Job `json:"events"`
}

// A bounded ring holds recent immutable progress. Always read
// the database and compare its digest before reusing parsed data. In
// particular a damaged record must never be masked by a cached response.
type cachedCheckpoint struct {
	slot   string
	sum    [sha256.Size]byte
	record checkpoint
}

func (c *checkpoint) last() Job { return c.Events[len(c.Events)-1] }

// Build transitions from the original policy so stored results can be
// verified on replay. The chain binds the tenant slot and previous state.
func (c *checkpoint) next(slot, id, status string) Job {
	previous := c.Input.Digest
	if len(c.Events) > 0 {
		previous = c.last().AuditChecksum
	}
	j := Job{ID: id, Status: status, Sequence: len(c.Events) + 1, PlanDigest: c.Input.Digest}
	switch status {
	case "succeeded":
		j.Plan = &c.Input
	case "degraded":
		fallback := c.Input.Fallback()
		j.Plan = &fallback
		j.PlanDigest = fallback.Digest
		j.DegradedFallbackUsed = true
	}
	j.AuditChecksum = digest(slot, previous, status, j.PlanDigest)
	return j
}

func (s *Service) advance(slot, id string, c *checkpoint, status string) error {
	event := c.next(slot, id, status)
	c.Events = append(c.Events, event)
	data, err := json.Marshal(c)
	if err != nil || s.db.Put([]byte(slot), data, &opt.WriteOptions{Sync: true}) != nil {
		return ErrUnavailable
	}
	if len(c.Events) >= 2 {
		s.recent[s.nextCache] = cachedCheckpoint{slot, sha256.Sum256(data), *c}
		s.nextCache = (s.nextCache + 1) % len(s.recent)
	}
	progress := &progressEvent{job: event}
	for sub := range s.active[slot] {
		sub.send(progress)
	}
	return nil
}

func (c *checkpoint) valid(slot, id string) bool {
	if len(c.Events) < 1 || len(c.Events) > 3 {
		return false
	}
	input, err := c.Input.verified()
	if err != nil {
		return false
	}
	replay := checkpoint{Input: input}
	for i, saved := range c.Events {
		if i == 0 && saved.Status != "queued" ||
			i == 1 && saved.Status != "running" ||
			i == 2 && saved.Status != "succeeded" && saved.Status != "degraded" && saved.Status != "failed" {
			return false
		}
		expected := replay.next(slot, id, saved.Status)
		if !reflect.DeepEqual(saved, expected) {
			return false
		}
		replay.Events = append(replay.Events, expected)
	}
	return true
}

// load runs under the service lock. An interrupted job has no live worker.
// On first access after restart, finish it locally without trusting a stale
// health decision or reissuing an external operation.
func (s *Service) load(tenant, id string) (*checkpoint, error) {
	if s.ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	if !validToken(tenant) || len(id) != 64 {
		return nil, ErrNotFound
	}
	slot := digest(tenant, id)
	data, err := s.db.Get([]byte(slot), nil)
	if err == leveldb.ErrNotFound {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	for i := range s.recent {
		cached := &s.recent[i]
		if cached.slot == slot && (len(cached.record.Events) == 3 || s.active[slot] != nil) && cached.sum == sha256.Sum256(data) {
			// Return a separate header, since the ring slot can be reused.
			record := cached.record
			return &record, nil
		}
	}
	var record checkpoint
	if json.Unmarshal(data, &record) != nil || !record.valid(slot, id) {
		return nil, ErrUnavailable
	}
	if s.active[slot] == nil && len(record.Events) < 3 {
		if len(record.Events) == 1 {
			if err := s.advance(slot, id, &record, "running"); err != nil {
				return nil, err
			}
		}
		if err := s.advance(slot, id, &record, "degraded"); err != nil {
			return nil, err
		}
	}
	return &record, nil
}
