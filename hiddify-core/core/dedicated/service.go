package dedicated

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
	"github.com/syndtr/goleveldb/leveldb/util"
)

const (
	maxActive    = 64
	maxPerTenant = 8
)

var (
	errConflict = errors.New("idempotency key conflict")
	errMissing  = errors.New("no such report")
	errBusy     = errors.New("report capacity reached")
)

// Service owns a single local report database. Only pending reports need a
// goroutine. Readers replay the fixed three-entry history from disk.
type Service struct {
	db      *leveldb.DB
	catalog catalog
	models  map[string]*bridge
	ctx     context.Context
	cancel  context.CancelFunc
	mu      sync.Mutex
	running map[jobKey]chan struct{}
	wg      sync.WaitGroup
}

// Open accepts a private, operator-provisioned state directory. An empty
// model socket makes local analysis the default.
func Open(dir, modelSocket string) (*Service, error) {
	if dir == "" {
		return nil, errConfig
	}
	dir = filepath.Clean(dir)
	access, err := readCatalog(dir)
	if err != nil {
		return nil, err
	}
	// Even when tenants share one adapter socket, one tenant's rejected
	// requests must never open the circuit breaker for another tenant.
	models := make(map[string]*bridge)
	if modelSocket != "" {
		for _, p := range access.grants {
			if p.write {
				models[p.tenant], err = newBridge(modelSocket)
				if err != nil {
					return nil, err
				}
			}
		}
	}
	path := filepath.Join(dir, "regional-health")
	if err := os.MkdirAll(path, 0700); err != nil {
		return nil, err
	}
	if !private(path, true) {
		return nil, errConfig
	}
	db, err := leveldb.OpenFile(path, &opt.Options{Strict: opt.StrictAll})
	if err != nil {
		return nil, errStore
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Service{ctx: ctx, cancel: cancel, db: db, catalog: access, models: models, running: make(map[jobKey]chan struct{})}
	if err := s.recoverPending(); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Service) Close() error {
	s.mu.Lock()
	s.cancel()
	s.mu.Unlock()
	s.wg.Wait()
	return s.db.Close()
}

func (s *Service) recoverPending() error {
	it := s.db.NewIterator(util.BytesPrefix([]byte("pending/")), nil)
	defer it.Release()
	s.mu.Lock()
	defer s.mu.Unlock()
	for it.Next() {
		tenant, id, ok := strings.Cut(strings.TrimPrefix(string(it.Key()), "pending/"), "/")
		if !ok || !tenantID.MatchString(tenant) || !hexID.MatchString(id) || len(s.running) >= maxActive {
			return errStore
		}
		k := jobKey{tenant, id}
		r, err := s.get(k)
		if err != nil {
			return errStore
		}
		s.launch(k, r, true)
	}
	return it.Error()
}

func (s *Service) submit(tenant, key string, input Report) (record, bool, error) {
	if err := input.Validate(); err != nil {
		return record{}, false, err
	}
	// One key space per tenant. Neither the database nor the client-visible
	// identifiers contain the caller's raw idempotency key.
	k := jobKey{tenant, digest(encode([2]string{tenant, key}))}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil {
		return record{}, false, errStore
	}
	prior, err := s.get(k)
	if err == nil {
		if prior.last().InputSHA256 != digest(encode(input)) {
			return record{}, false, errConflict
		}
		return prior, false, nil
	}
	if !errors.Is(err, errMissing) {
		return record{}, false, err
	}
	count := 0
	for active := range s.running {
		if active.tenant == tenant {
			count++
		}
	}
	if count >= maxPerTenant || len(s.running) >= maxActive {
		return record{}, false, errBusy
	}
	r := record{Input: input, Webhook: "disabled"}
	if _, ok := s.catalog.hooks[tenant]; ok {
		r.Webhook = "pending"
	}
	r.appendEvent(k.id, nil)
	if err := s.save(k, r); err != nil {
		return record{}, false, err
	}
	s.launch(k, r, false)
	return r, true, nil
}

// Read the history and subscribe in the same critical section, so a
// completion concurrent with a reconnect can never be missed.
func (s *Service) watch(k jobKey) (record, <-chan struct{}, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.get(k)
	if err == nil && len(r.Events) < len(stages) && s.running[k] == nil {
		err = errStore
	}
	return r, s.running[k], err
}

func (s *Service) commit(k jobKey, r record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.save(k, r); err != nil {
		return err
	}
	close(s.running[k])
	s.running[k] = make(chan struct{})
	return nil
}

// Called with mu held. The worker owns its record. No socket I/O holds mu.
func (s *Service) launch(k jobKey, r record, recovering bool) {
	s.running[k] = make(chan struct{})
	s.wg.Go(func() {
		defer func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			close(s.running[k])
			delete(s.running, k)
		}()
		if len(r.Events) == 1 {
			r.appendEvent(k.id, nil)
			if s.commit(k, r) != nil {
				return
			}
		}
		if len(r.Events) == 2 {
			model := s.models[k.tenant]
			// Don't reissue inference after a crash with an uncertain outcome.
			if recovering {
				model = nil
			}
			result := analyze(s.ctx, r.Input, model)
			if recovering && result.FallbackReason == "local_only" {
				result.FallbackReason = "interrupted"
			}
			r.appendEvent(k.id, &result)
			if s.commit(k, r) != nil {
				return
			}
		}
		if r.Webhook == "pending" {
			hook, ok := s.catalog.hooks[k.tenant]
			if ok && hook.deliver(s.ctx, r.last()) == nil {
				r.Webhook = "delivered"
			} else if s.ctx.Err() != nil {
				return
			} else {
				r.Webhook = "failed"
			}
			// A failed commit leaves the durable callback pending for restart.
			_ = s.commit(k, r)
		}
	})
}
