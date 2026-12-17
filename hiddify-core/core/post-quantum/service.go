package hybrid

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

func (r *reader) cursor(q Query, degraded bool, last key) string {
	if last.Subject == 0 {
		return ""
	}
	q.Cursor = ""
	payload := encode(last)
	sig := r.mac("cursor", encode([]any{q, degraded, last}))
	return base64.RawURLEncoding.EncodeToString(append(sig, payload...))
}

func (r *reader) resume(q Query, degraded bool) (key, error) {
	if q.Cursor == "" {
		return key{}, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(q.Cursor)
	var k key
	if err != nil || len(raw) <= sha256.Size || json.Unmarshal(raw[sha256.Size:], &k) != nil ||
		k.Subject <= 0 || k.Subject > maxRows || k.Score <= 0 || math.IsInf(k.Score, 0) || !hmac.Equal([]byte(q.Cursor), []byte(r.cursor(q, degraded, k))) {
		return key{}, errConflict
	}
	return k, nil
}

type Event struct {
	Name     string `json:"event"`
	Version  string `json:"version"`
	ID       string `json:"id"`
	Sequence int    `json:"sequence"`
	Status   string `json:"status"`
	Degraded bool   `json:"degraded_fallback_used"`
	Previous string `json:"previous"`
	Digest   string `json:"payload_sha256"`
	Checksum string `json:"audit_checksum,omitempty"`
}

type Job struct {
	ID          string  `json:"id"`
	RequestHash string  `json:"request_sha256"`
	Events      []Event `json:"events"`
	Page        *Page   `json:"page,omitempty"`
}

func (j Job) last() Event { return j.Events[len(j.Events)-1] }

func (j *Job) advance(status string, degraded bool, page *Page) {
	e := Event{Name: EventName, Version: Version, ID: j.ID, Sequence: len(j.Events) + 1, Status: status, Degraded: degraded, Digest: j.RequestHash}
	if len(j.Events) > 0 {
		e.Previous = j.last().Checksum
	}
	if page != nil {
		e.Digest = hash(encode(page))
	}
	e.Checksum = hash(encode(e))
	j.Events = append(j.Events, e)
	j.Page = page
}

type Service struct {
	db      *leveldb.DB
	readers map[string]*reader
	dir     string
	budget  int
	mu      sync.Mutex
	active  map[string]chan struct{}
	counts  map[string]int
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

func Open(dir string, budget int) (*Service, error) {
	if dir == "" || budget < 1 || budget > MaxBudget {
		return nil, ErrInvalid
	}
	dir = filepath.Clean(dir)
	if !private(dir, true) {
		return nil, ErrInvalid
	}
	readers, err := loadCatalog(dir)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "vipro_vpn_core_f06_state_f06")
	if err := os.MkdirAll(path, 0700); err != nil {
		return nil, err
	}
	if !private(path, true) {
		return nil, ErrInvalid
	}
	db, err := leveldb.OpenFile(path, &opt.Options{Strict: opt.StrictAll})
	if err != nil {
		return nil, errUnavailable
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Service{db: db, readers: readers, dir: dir, budget: budget, active: make(map[string]chan struct{}), counts: make(map[string]int), ctx: ctx, cancel: cancel}, nil
}

func (s *Service) Close() error {
	s.mu.Lock()
	s.cancel()
	s.mu.Unlock()
	s.wg.Wait()
	return s.db.Close()
}

func (s *Service) save(r *reader, j Job) error {
	raw := encode(j)
	sealed := append(r.mac("job/"+j.ID, raw), raw...)
	if s.db.Put([]byte(r.scope+"/"+j.ID), sealed, &opt.WriteOptions{Sync: true}) != nil {
		return errUnavailable
	}
	return nil
}

func (s *Service) load(r *reader, id string) (Job, error) {
	if !hexID.MatchString(id) {
		return Job{}, errMissing
	}
	raw, err := s.db.Get([]byte(r.scope+"/"+id), nil)
	if errors.Is(err, leveldb.ErrNotFound) {
		return Job{}, errMissing
	}
	if err != nil || len(raw) <= sha256.Size {
		return Job{}, errUnavailable
	}
	body := raw[sha256.Size:]
	var j Job
	if !hmac.Equal(raw[:sha256.Size], r.mac("job/"+id, body)) || json.Unmarshal(body, &j) != nil || len(j.Events) == 0 || j.ID != id {
		return Job{}, errUnavailable
	}
	// A crash may leave accepted work without a worker. Preserve the receipt
	// and report a terminal interruption instead of silently running it twice.
	if s.active[id] == nil && (j.last().Status == "queued" || j.last().Status == "running") {
		j.advance("interrupted", j.last().Degraded, nil)
		if err := s.save(r, j); err != nil {
			return Job{}, err
		}
	}
	return j, nil
}

func (s *Service) watch(r *reader, id string) (Job, <-chan struct{}, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, err := s.load(r, id)
	return j, s.active[id], err
}

func (s *Service) submit(r *reader, token string, q Query) (Job, bool, error) {
	if len(token) == 0 || len(token) > 128 {
		return Job{}, false, ErrInvalid
	}
	for _, c := range token {
		if c < '!' || c > '~' || c == ',' {
			return Job{}, false, ErrInvalid
		}
	}
	if err := q.validate(r.sources); err != nil {
		return Job{}, false, err
	}
	id := hash(r.mac("request", []byte(token)))
	fingerprint := hash(encode(q))
	degraded := r.degraded(q.Sources)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil {
		return Job{}, false, errUnavailable
	}
	if prior, err := s.load(r, id); err == nil {
		if prior.RequestHash != fingerprint {
			return Job{}, false, errConflict
		}
		return prior, false, nil
	} else if !errors.Is(err, errMissing) {
		return Job{}, false, err
	}
	after, err := r.resume(q, degraded)
	if err != nil {
		return Job{}, false, err
	}
	if len(s.active) >= 16 || s.counts[r.scope] >= 4 {
		return Job{}, false, errBusy
	}
	j := Job{ID: id, RequestHash: fingerprint}
	j.advance("queued", degraded, nil)
	if err := s.save(r, j); err != nil {
		return Job{}, false, err
	}
	s.active[id] = make(chan struct{})
	s.counts[r.scope]++
	s.wg.Go(func() { s.run(r, j, q, after, degraded) })
	return j, true, nil
}

func (s *Service) run(r *reader, j Job, q Query, after key, degraded bool) {
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		close(s.active[j.ID])
		delete(s.active, j.ID)
		s.counts[r.scope]--
	}()
	j.advance("running", degraded, nil)
	s.mu.Lock()
	err := s.save(r, j)
	close(s.active[j.ID])
	s.active[j.ID] = make(chan struct{})
	s.mu.Unlock()
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
	defer cancel()
	page, next, err := search(ctx, r.sources, q, after, degraded, s.dir, s.budget)
	if err == nil {
		page.NextCursor = r.cursor(q, degraded, next)
		j.advance("completed", degraded, &page)
	} else {
		j.advance("failed", degraded, nil)
	}
	s.mu.Lock()
	// A failed durable commit leaves the previous event. Readers detect
	// the missing worker on the next read and surface the interruption.
	_ = s.save(r, j)
	s.mu.Unlock()
}
