package mesh

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

// The canonical plan and its short audit history form a single atomic record.
// A synchronous LevelDB put is also the idempotency checkpoint.
type checkpoint struct {
	Plan   Plan  `json:"plan"`
	Events []Job `json:"events"`
}

func openStore(dir string) (*leveldb.DB, error) {
	path := filepath.Join(dir, "mesh-jobs")
	for _, d := range []string{dir, path} {
		if err := os.MkdirAll(d, 0700); err != nil {
			return nil, err
		}
		info, err := os.Lstat(d)
		if err != nil || !info.IsDir() || (d == path && runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
			return nil, ErrInvalid
		}
	}
	return leveldb.OpenFile(path, &opt.Options{Strict: opt.StrictAll})
}

func digest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func (c *checkpoint) last() Job { return c.Events[len(c.Events)-1] }

func (c *checkpoint) next(tenant, id, status string) Job {
	prev := digest(tenant)
	if len(c.Events) > 0 {
		prev = c.last().AuditChecksum
	}
	job := Job{ID: id, Sequence: len(c.Events) + 1, Status: status,
		PlanDigest: c.Plan.Digest, DegradedFallbackUsed: status == "degraded"}
	data, _ := json.Marshal(job) // Job contains only strings, integers and a boolean.
	job.AuditChecksum = digest(prev + string(data))
	return job
}

func (s *Service) save(tenant, id string, c *checkpoint, statuses ...string) error {
	for _, status := range statuses {
		c.Events = append(c.Events, c.next(tenant, id, status))
	}
	data, err := json.Marshal(c)
	if err != nil || s.db.Put([]byte(digest(tenant)+id), data, &opt.WriteOptions{Sync: true}) != nil {
		return ErrUnavailable
	}
	return nil
}

func validTransition(from, to string) bool {
	switch from {
	case "":
		return to == "queued"
	case "queued":
		return to == "running" || to == "failed"
	case "running":
		return to == "succeeded" || to == "degraded" || to == "failed"
	default:
		return false
	}
}

// Rebuild the complete checkpoint from the canonical payload and its statuses.
// This checks corruption and tenant binding. It assumes a trusted local store.
func (c *checkpoint) valid(tenant, id string, data []byte) bool {
	if len(c.Events) == 0 || len(c.Events) > maxEvents {
		return false
	}
	plan, err := Compile(Request{Version: Version, Nodes: c.Plan.Nodes})
	if err != nil {
		return false
	}
	expected := checkpoint{Plan: plan}
	prev := ""
	for _, event := range c.Events {
		if !validTransition(prev, event.Status) {
			return false
		}
		expected.Events = append(expected.Events, expected.next(tenant, id, event.Status))
		prev = event.Status
	}
	encoded, err := json.Marshal(expected)
	return err == nil && bytes.Equal(encoded, data)
}

// Caller holds s.mu, so an unfinished job with no worker was interrupted.
// Record failure on first access rather than replaying uncertain side effects.
func (s *Service) load(tenant, id string) (checkpoint, error) {
	if s.ctx.Err() != nil {
		return checkpoint{}, ErrUnavailable
	}
	if !validToken(tenant) || len(id) != sha256.Size*2 {
		return checkpoint{}, ErrNotFound
	}
	data, err := s.db.Get([]byte(digest(tenant)+id), nil)
	if errors.Is(err, leveldb.ErrNotFound) {
		return checkpoint{}, ErrNotFound
	}
	var c checkpoint
	if err != nil || json.Unmarshal(data, &c) != nil || !c.valid(tenant, id, data) {
		return checkpoint{}, ErrUnavailable
	}
	if status := c.last().Status; s.active[id] == nil && (status == "queued" || status == "running") {
		if err := s.save(tenant, id, &c, "failed"); err != nil {
			return checkpoint{}, err
		}
	}
	return c, nil
}
