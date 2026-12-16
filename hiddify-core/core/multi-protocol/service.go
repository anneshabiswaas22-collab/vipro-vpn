package mesh

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/syndtr/goleveldb/leveldb"
)

var (
	ErrNotFound    = errors.New("mesh job not found")
	ErrConflict    = errors.New("idempotency key already used for a different plan")
	ErrInvalid     = errors.New("invalid mesh request")
	ErrBusy        = errors.New("mesh service busy")
	ErrUnavailable = errors.New("mesh service unavailable")
)

// Executor validates a compiled plan against the tenant's local profiles. It
// must honor cancellation and return ErrUnavailable for a provider outage.
type Executor func(context.Context, string, Plan) error

type Job struct {
	ID                   string `json:"id"`
	Status               string `json:"status"`
	Sequence             int    `json:"sequence"`
	PlanDigest           string `json:"plan_digest"`
	DegradedFallbackUsed bool   `json:"degraded_fallback_used"`
	AuditChecksum        string `json:"audit_checksum"`
}

const (
	maxActive         = 16
	validationTimeout = 250 * time.Millisecond
	maxSubscribers    = 32
	maxEvents         = 3
)

type Service struct {
	db         *leveldb.DB
	execute    Executor
	validators chan struct{}
	ctx        context.Context
	cancel     context.CancelFunc
	mu         sync.Mutex
	active     map[string]map[chan Job]func() bool
	workers    sync.WaitGroup
	closeOnce  sync.Once
	closeErr   error
}

func validToken(s string) bool {
	if len(s) < 1 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if c < '!' || c > '~' {
			return false
		}
	}
	return true
}

// NewService opens a private, single-process store. Only opaque plan references
// and progress are persisted. Neither profile contents nor raw keys are stored.
func NewService(stateDir string, executor Executor) (*Service, error) {
	if executor == nil || stateDir == "" {
		return nil, ErrInvalid
	}
	db, err := openStore(stateDir)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Service{
		db: db, execute: executor, validators: make(chan struct{}, maxActive), ctx: ctx, cancel: cancel,
		active: make(map[string]map[chan Job]func() bool),
	}, nil
}

func (s *Service) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.cancel()
		s.mu.Unlock()
		s.workers.Wait()
		s.closeErr = s.db.Close()
	})
	return s.closeErr
}

// Submit durably accepts the job before starting work. After that point the
// HTTP request can disconnect without cancelling the shared execution.
func (s *Service) Submit(ctx context.Context, tenant, key string, req Request) (Job, error) {
	if !validToken(tenant) || !validToken(key) {
		return Job{}, ErrInvalid
	}
	plan, err := Compile(req)
	if err != nil {
		return Job{}, err
	}
	id := digest(tenant + "\x00" + key)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return Job{}, err
	}
	stored, err := s.load(tenant, id)
	if err == nil {
		if stored.Plan.Digest != plan.Digest {
			return Job{}, ErrConflict
		}
		return stored.last(), nil
	}
	if !errors.Is(err, ErrNotFound) {
		return Job{}, err
	}
	if len(s.active) >= maxActive {
		return Job{}, ErrBusy
	}
	// A free worker slot is reserved under this lock. Nothing can observe
	// admission and dispatch separately, so persist both events atomically.
	record := checkpoint{Plan: plan}
	if err := s.save(tenant, id, &record, "queued", "running"); err != nil {
		return Job{}, err
	}
	s.active[id] = make(map[chan Job]func() bool)
	s.workers.Add(1)
	go s.run(tenant, id, record)
	return record.last(), nil
}

// Keep validation separate from the durable state machine. Even a resolver
// that stops responding to cancellation cannot stall progress or accumulate
// unbounded workers. A late result has no access to checkpoint storage.
func (s *Service) validate(ctx context.Context, tenant string, plan Plan) error {
	select {
	case s.validators <- struct{}{}:
	default:
		return ErrUnavailable
	}
	plan.Nodes = slices.Clone(plan.Nodes)
	for i := range plan.Nodes {
		plan.Nodes[i].DependsOn = slices.Clone(plan.Nodes[i].DependsOn)
	}
	done := make(chan error, 1)
	go func() {
		defer func() {
			<-s.validators
			if recover() != nil {
				done <- ErrInvalid
			}
		}()
		done <- s.execute(ctx, tenant, plan)
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-done:
		return err
	}
}

func (s *Service) run(tenant, id string, record checkpoint) {
	defer s.workers.Done()
	ctx, cancel := context.WithTimeout(s.ctx, validationTimeout)
	defer cancel()
	err := s.validate(ctx, tenant, record.Plan)
	status := "failed"
	switch {
	case s.ctx.Err() != nil:
		// Closing the service cancels outstanding work.
	case errors.Is(err, ErrUnavailable), errors.Is(err, context.DeadlineExceeded), ctx.Err() == context.DeadlineExceeded:
		// Keep the durable, locally compiled plan as the offline result.
		// Never claim the missing provider validated its profiles.
		status = "degraded"
	case err == nil:
		status = "succeeded"
	}

	// Each subscriber has room for the entire history. Publish the terminal
	// event only after it is durable, even if no clients are still listening.
	s.mu.Lock()
	defer s.mu.Unlock()
	err = s.save(tenant, id, &record, status)
	for ch, stop := range s.active[id] {
		if err == nil {
			ch <- record.last()
		}
		stop()
		close(ch)
	}
	delete(s.active, id)
}

func (s *Service) Get(tenant, id string) (Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	record, err := s.load(tenant, id)
	if err != nil {
		return Job{}, err
	}
	return record.last(), nil
}

func (s *Service) Events(ctx context.Context, tenant, id string) (<-chan Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	record, err := s.load(tenant, id)
	if err != nil {
		return nil, err
	}
	listeners := s.active[id]
	if len(listeners) >= maxSubscribers {
		return nil, ErrBusy
	}
	ch := make(chan Job, maxEvents)
	for _, event := range record.Events {
		ch <- event
	}
	if listeners == nil {
		close(ch)
	} else {
		listeners[ch] = context.AfterFunc(ctx, func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if _, ok := s.active[id][ch]; ok {
				delete(s.active[id], ch)
				close(ch)
			}
		})
	}
	return ch, nil
}
