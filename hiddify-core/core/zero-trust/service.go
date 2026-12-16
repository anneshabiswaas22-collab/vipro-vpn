package zerotrust

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/syndtr/goleveldb/leveldb"
)

var (
	ErrNotFound    = errors.New("split-tunnel job not found")
	ErrConflict    = errors.New("idempotency key already used for a different policy")
	ErrBusy        = errors.New("split-tunnel service busy")
	ErrUnavailable = errors.New("split-tunnel service unavailable")
)

const (
	maxWorkers       = 16
	maxWaiters       = 5 * maxWorkers
	admissionTimeout = 350 * time.Millisecond
	// Keep large policy batches from consuming the same number of slots as
	// small ones. At most four full batches can be in flight at once.
	maxActiveRules = 4 * MaxRules
	maxSubscribers = 32
	probeTimeout   = 200 * time.Millisecond
)

type Job struct {
	ID                   string `json:"id"`
	Status               string `json:"status"`
	Sequence             int    `json:"sequence"`
	PlanDigest           string `json:"plan_digest"`
	AuditChecksum        string `json:"audit_checksum"`
	DegradedFallbackUsed bool   `json:"degraded_fallback_used"`
	Plan                 *Plan  `json:"plan,omitempty"`
}

type subscription struct {
	send  func(*progressEvent)
	close func()
	stop  func() bool
}

type subscribers map[*subscription]struct{}

// Service serializes admission, durable updates and subscription changes.
// Availability checks run outside the lock and cannot change a completed job.
type Service struct {
	db          *leveldb.DB
	available   func(context.Context, string) bool
	probes      chan struct{}
	ctx         context.Context
	cancel      context.CancelFunc
	mu          sync.Mutex
	active      map[string]subscribers
	activeRules int
	waiters     int
	capacity    chan struct{}
	workers     sync.WaitGroup
	closeOnce   sync.Once
	closeErr    error
}

// NewService opens private job storage. The local availability callback must
// honor its context. Missing or slow health information fails closed.
func NewService(dir string, available func(context.Context, string) bool) (*Service, error) {
	if dir == "" {
		return nil, ErrInvalid
	}
	db, err := openStore(dir)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Service{
		db: db, available: available, probes: make(chan struct{}, maxWorkers),
		ctx: ctx, cancel: cancel, capacity: make(chan struct{}), active: make(map[string]subscribers),
	}, nil
}

func (s *Service) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.cancel()
		s.mu.Unlock()
		s.workers.Wait()
		if s.db.Close() != nil {
			s.closeErr = ErrUnavailable
		}
	})
	return s.closeErr
}

func validToken(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if c < '!' || c > '~' {
			return false
		}
	}
	return true
}

// Submit commits acceptance before returning. A disconnected HTTP client
// cannot cancel a job already shared with another caller.
func (s *Service) Submit(ctx context.Context, tenant, key string, req Request) (Job, error) {
	return s.submit(ctx, tenant, key, req, false)
}

// The REST trigger can absorb a bounded burst without a full Retry-After
// round trip. Direct callers retain nonblocking admission.
func (s *Service) submit(ctx context.Context, tenant, key string, req Request, wait bool) (Job, error) {
	if !validToken(tenant) || !validToken(key) {
		return Job{}, ErrInvalid
	}
	plan, err := Compile(req)
	if err != nil {
		return Job{}, err
	}
	id := digest(tenant, key)
	s.mu.Lock()
	defer s.mu.Unlock()
	var timer *time.Timer
	for {
		if err := ctx.Err(); err != nil {
			return Job{}, err
		}
		if s.ctx.Err() != nil {
			return Job{}, ErrUnavailable
		}
		previous, err := s.load(tenant, id)
		if err == nil {
			if previous.Input.Digest != plan.Digest {
				return Job{}, ErrConflict
			}
			return previous.last(), nil
		}
		if err != ErrNotFound {
			return Job{}, err
		}
		if len(s.active) < maxWorkers && s.activeRules+len(plan.Rules) <= maxActiveRules {
			break
		}
		if !wait {
			return Job{}, ErrBusy
		}
		if timer == nil {
			if s.waiters >= maxWaiters {
				return Job{}, ErrBusy
			}
			s.waiters++
			timer = time.NewTimer(admissionTimeout)
			defer func() { timer.Stop(); s.waiters-- }()
		}
		// Capture the notification while holding mu so a completion can't
		// be lost. Recheck the key after waking in case another request won.
		capacity := s.capacity
		s.mu.Unlock()
		select {
		case <-capacity:
		case <-ctx.Done():
		case <-s.ctx.Done():
		case <-timer.C:
			s.mu.Lock()
			return Job{}, ErrBusy
		}
		s.mu.Lock()
	}
	record := &checkpoint{Input: plan}
	slot := digest(tenant, id)
	if err := s.advance(slot, id, record, "queued"); err != nil {
		return Job{}, err
	}
	accepted := record.last()
	s.active[slot] = make(subscribers)
	s.activeRules += len(plan.Rules)
	s.workers.Add(1)
	go s.run(tenant, slot, id, record)
	return accepted, nil
}

func (s *Service) run(tenant, slot, id string, record *checkpoint) {
	defer s.workers.Done()
	s.mu.Lock()
	err := s.advance(slot, id, record, "running")
	if err == nil {
		s.mu.Unlock()
		status := s.poolStatus(tenant)
		s.mu.Lock()
		// A failed write is never broadcast. The last durable checkpoint
		// can be recovered by the next reader.
		s.advance(slot, id, record, status)
	}
	for sub := range s.active[slot] {
		delete(s.active[slot], sub)
		sub.stop()
		sub.close()
	}
	s.activeRules -= len(record.Input.Rules)
	delete(s.active, slot)
	if s.waiters > 0 {
		close(s.capacity)
		s.capacity = make(chan struct{})
	}
	s.mu.Unlock()
}

func (s *Service) poolStatus(tenant string) string {
	if s.available == nil {
		return "degraded"
	}
	// Bound outstanding probes even if a provider ignores cancellation.
	select {
	case s.probes <- struct{}{}:
	default:
		return "degraded"
	}
	ctx, cancel := context.WithTimeout(s.ctx, probeTimeout)
	defer cancel()
	result := make(chan string, 1)
	go func() {
		defer func() {
			<-s.probes
			if recover() != nil {
				// Do not propagate provider details or issue a policy on internal faults.
				result <- "failed"
			}
		}()
		if s.available(ctx, tenant) {
			result <- "succeeded"
		} else {
			result <- "degraded"
		}
	}()
	select {
	case <-ctx.Done():
		return "degraded"
	case status := <-result:
		if ctx.Err() != nil {
			return "degraded"
		}
		return status
	}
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

// Events replays committed progress and subscribes atomically. A job has
// exactly three transitions, so slow readers never block a worker.
func (s *Service) Events(ctx context.Context, tenant, id string) (<-chan Job, error) {
	return subscribe(ctx, s, tenant, id, func(event *progressEvent) Job { return event.job.clone() })
}

// Public Go subscribers own their plans. Internal stream handlers share one
// immutable event per transition and encode it at most once per transport.
func subscribe[T any](ctx context.Context, s *Service, tenant, id string, project func(*progressEvent) T) (<-chan T, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	record, err := s.load(tenant, id)
	if err != nil {
		return nil, err
	}
	listeners := s.active[digest(tenant, id)]
	if len(listeners) >= maxSubscribers {
		return nil, ErrBusy
	}
	ch := make(chan T, 3)
	for _, event := range record.Events {
		ch <- project(&progressEvent{job: event})
	}
	if listeners == nil {
		close(ch)
	} else {
		sub := &subscription{
			send:  func(event *progressEvent) { ch <- project(event) },
			close: func() { close(ch) },
		}
		listeners[sub] = struct{}{}
		sub.stop = context.AfterFunc(ctx, func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if _, ok := listeners[sub]; ok {
				delete(listeners, sub)
				close(ch)
			}
		})
	}
	return ch, nil
}

// An observer must not be able to mutate another observer's policy.
func (j Job) clone() Job {
	if j.Plan != nil {
		p := *j.Plan
		p.Rules = slices.Clone(p.Rules)
		j.Plan = &p
	}
	return j
}
