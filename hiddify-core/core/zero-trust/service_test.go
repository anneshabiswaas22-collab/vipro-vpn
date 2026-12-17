package zerotrust

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func servicePolicy() Request {
	return Request{Version: Version, Rules: []Rule{
		{CIDR: "192.0.2.0/24", Action: "tunnel"},
		{CIDR: "192.0.2.1/32", Action: "direct"},
	}}
}

func jobService(t testing.TB, dir string, probe func(context.Context, string) bool) *Service {
	t.Helper()
	s, err := NewService(dir, probe)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	return s
}

func history(t *testing.T, s *Service, tenant, id string) []Job {
	t.Helper()
	ch, err := s.Events(t.Context(), tenant, id)
	require.NoError(t, err)
	var events []Job
	for job := range ch {
		events = append(events, job)
	}
	require.Len(t, events, 3)
	return events
}

func TestServiceIdempotencyAndIsolation(t *testing.T) {
	dir := t.TempDir()
	var calls atomic.Int32
	s := jobService(t, dir, func(ctx context.Context, tenant string) bool {
		calls.Add(1)
		return tenant == "alpha"
	})
	req := servicePolicy()
	first, err := s.Submit(t.Context(), "alpha", "key", req)
	require.NoError(t, err)
	require.Equal(t, "queued", first.Status)
	require.Nil(t, first.Plan)
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			job, err := s.Submit(t.Context(), "alpha", "key", req)
			if err != nil || job.ID != first.ID {
				t.Errorf("idempotent submission returned a different job or error %v", err)
			}
		})
	}
	wg.Wait()
	events := history(t, s, "alpha", first.ID)
	require.Equal(t, int32(1), calls.Load())
	req.Rules[0].Action = "direct"
	_, err = s.Submit(t.Context(), "alpha", "key", req)
	require.ErrorIs(t, err, ErrConflict)
	_, err = s.Get("beta", first.ID)
	require.ErrorIs(t, err, ErrNotFound)
	_, err = s.Events(t.Context(), "beta", first.ID)
	require.ErrorIs(t, err, ErrNotFound)
	other, err := s.Submit(t.Context(), "beta", "key", servicePolicy())
	require.NoError(t, err)
	require.NotEqual(t, first.ID, other.ID)
	require.Equal(t, "degraded", history(t, s, "beta", other.ID)[2].Status)

	for i, status := range []string{"queued", "running", "succeeded"} {
		event := events[i]
		require.Equal(t, status, event.Status)
		require.Equal(t, i+1, event.Sequence)
		require.Len(t, event.AuditChecksum, 64)
		require.Equal(t, i == 2, event.Plan != nil)
		if i > 0 {
			require.NotEqual(t, event.AuditChecksum, events[i-1].AuditChecksum)
		}
	}
	require.Equal(t, "tunnel", events[2].Plan.Decide(netip.MustParseAddr("192.0.2.2")))
	require.NoError(t, s.Close())
	reopened := jobService(t, dir, nil)
	require.Equal(t, events, history(t, reopened, "alpha", first.ID))
	duplicate, err := reopened.Submit(t.Context(), "alpha", "key", servicePolicy())
	require.NoError(t, err)
	require.Equal(t, events[2], duplicate)
}

func TestServiceFallbackDeadline(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	for name, probe := range map[string]func(context.Context, string) bool{
		"missing":     nil,
		"unavailable": func(context.Context, string) bool { return false },
		"stalled":     func(context.Context, string) bool { <-release; return true },
	} {
		t.Run(name, func(t *testing.T) {
			s := jobService(t, t.TempDir(), probe)
			start := time.Now()
			job, err := s.Submit(t.Context(), "alpha", "key", servicePolicy())
			require.NoError(t, err)
			result := history(t, s, "alpha", job.ID)[2]
			require.Less(t, time.Since(start), 500*time.Millisecond)
			require.Equal(t, "degraded", result.Status)
			require.True(t, result.DegradedFallbackUsed)
			require.NotEqual(t, job.PlanDigest, result.PlanDigest)
			require.Equal(t, result.PlanDigest, result.Plan.Digest)
			require.Equal(t, "block", result.Plan.Decide(netip.MustParseAddr("192.0.2.2")))
			require.Equal(t, "direct", result.Plan.Decide(netip.MustParseAddr("192.0.2.1")))
		})
	}
}

func TestServiceProviderFault(t *testing.T) {
	s := jobService(t, t.TempDir(), func(context.Context, string) bool { panic("sensitive provider detail") })
	job, err := s.Submit(t.Context(), "alpha", "key", servicePolicy())
	require.NoError(t, err)
	result := history(t, s, "alpha", job.ID)[2]
	require.Equal(t, "failed", result.Status)
	require.Nil(t, result.Plan)
}

func TestServiceLiveSubscribers(t *testing.T) {
	release := make(chan struct{})
	s := jobService(t, t.TempDir(), func(ctx context.Context, _ string) bool {
		select {
		case <-ctx.Done():
			return false
		case <-release:
			return true
		}
	})
	job, err := s.Submit(t.Context(), "alpha", "key", servicePolicy())
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	channels := make([]<-chan Job, maxSubscribers)
	for i := range channels {
		observer := t.Context()
		if i == 0 {
			observer = ctx
		}
		channels[i], err = s.Events(observer, "alpha", job.ID)
		require.NoError(t, err)
	}
	_, err = s.Events(t.Context(), "alpha", job.ID)
	require.ErrorIs(t, err, ErrBusy)
	cancel()
	for event := range channels[0] {
		require.Nil(t, event.Plan)
	}
	close(release)
	for _, ch := range channels[1:] {
		require.Equal(t, "queued", (<-ch).Status)
		require.Equal(t, "running", (<-ch).Status)
		last := <-ch
		require.Equal(t, "succeeded", last.Status)
		require.Equal(t, "direct", last.Plan.Rules[0].Action)
		last.Plan.Rules[0].Action = "block"
		_, ok := <-ch
		require.False(t, ok)
	}
	result, err := s.Get("alpha", job.ID)
	require.NoError(t, err)
	require.Equal(t, "direct", result.Plan.Rules[0].Action)
}

func TestServiceInterruptedAndDamagedCheckpoints(t *testing.T) {
	dir := t.TempDir()
	s := jobService(t, dir, nil)
	input, err := Compile(servicePolicy())
	require.NoError(t, err)
	// Seed only the prefix of history that made it to disk before a crash.
	for _, key := range []string{"queued", "running"} {
		id := digest("alpha", key)
		slot := digest("alpha", id)
		c := checkpoint{Input: input}
		require.NoError(t, s.advance(slot, id, &c, "queued"))
		if key == "running" {
			require.NoError(t, s.advance(slot, id, &c, "running"))
		}
	}
	require.NoError(t, s.Close())
	s = jobService(t, dir, func(context.Context, string) bool { return true })
	for _, key := range []string{"queued", "running"} {
		id := digest("alpha", key)
		events := history(t, s, "alpha", id)
		require.Equal(t, "degraded", events[2].Status)
		require.Equal(t, events, history(t, s, "alpha", id))
		slot := []byte(digest("alpha", id))
		if key == "queued" {
			events[0].AuditChecksum = "bad"
		} else {
			events[2].Plan.Rules[0].Action = "tunnel"
		}
		data, err := json.Marshal(checkpoint{Input: input, Events: events})
		require.NoError(t, err)
		require.NoError(t, s.db.Put(slot, data, nil))
		_, err = s.Get("alpha", id)
		require.ErrorIs(t, err, ErrUnavailable)
		_, err = s.Submit(t.Context(), "alpha", key, servicePolicy())
		require.ErrorIs(t, err, ErrUnavailable)
	}
}

func TestServiceRejectsInvalidAndClosedRequests(t *testing.T) {
	_, err := NewService("", nil)
	require.ErrorIs(t, err, ErrInvalid)
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(file, nil, 0600))
	_, err = NewService(file, nil)
	require.ErrorIs(t, err, ErrUnavailable)
	s := jobService(t, dir, nil)
	_, err = NewService(dir, nil)
	require.ErrorIs(t, err, ErrUnavailable)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = s.Submit(ctx, "alpha", "key", servicePolicy())
	require.ErrorIs(t, err, context.Canceled)
	_, err = s.Events(ctx, "alpha", "id")
	require.ErrorIs(t, err, context.Canceled)
	for _, key := range []string{"", "space here", "newline\n", strings.Repeat("a", 129)} {
		_, err = s.Submit(t.Context(), "alpha", key, servicePolicy())
		require.ErrorIs(t, err, ErrInvalid)
	}
	_, err = s.Submit(t.Context(), "alpha", "key", Request{})
	require.ErrorIs(t, err, ErrInvalid)
	_, err = s.Get("alpha", "short")
	require.ErrorIs(t, err, ErrNotFound)
	require.NoError(t, s.Close())
	_, err = s.Get("alpha", "short")
	require.ErrorIs(t, err, ErrUnavailable)
	_, err = s.Submit(t.Context(), "alpha", "key", servicePolicy())
	require.ErrorIs(t, err, ErrUnavailable)
}

func TestServiceBackpressure(t *testing.T) {
	s := jobService(t, t.TempDir(), func(ctx context.Context, _ string) bool { <-ctx.Done(); return false })
	for i := range maxWorkers {
		_, err := s.Submit(t.Context(), "alpha", strconv.Itoa(i), servicePolicy())
		require.NoError(t, err)
	}
	_, err := s.Submit(t.Context(), "alpha", "full", servicePolicy())
	require.ErrorIs(t, err, ErrBusy)
	_, err = s.Submit(t.Context(), "alpha", "0", servicePolicy())
	require.NoError(t, err)
	require.NoError(t, s.Close())
}

func fullPolicy() Request {
	req := Request{Version: Version}
	for i := range MaxRules {
		req.Rules = append(req.Rules, Rule{CIDR: fmt.Sprintf("192.0.2.%d/32", i), Action: "tunnel"})
	}
	return req
}

func TestServiceRuleBudget(t *testing.T) {
	release := make(chan struct{})
	s := jobService(t, t.TempDir(), func(ctx context.Context, _ string) bool {
		select {
		case <-release:
			return true
		case <-ctx.Done():
			return false
		}
	})
	var jobs []Job
	for i := range 4 {
		job, err := s.Submit(t.Context(), "alpha", strconv.Itoa(i), fullPolicy())
		require.NoError(t, err)
		jobs = append(jobs, job)
	}
	_, err := s.Submit(t.Context(), "alpha", "larger", fullPolicy())
	require.ErrorIs(t, err, ErrBusy)
	duplicate, err := s.Submit(t.Context(), "alpha", "0", fullPolicy())
	require.NoError(t, err)
	require.Equal(t, jobs[0].ID, duplicate.ID)
	close(release)
	for _, j := range jobs {
		require.Equal(t, "succeeded", history(t, s, "alpha", j.ID)[2].Status)
	}
	_, err = s.Submit(t.Context(), "alpha", "larger", fullPolicy())
	require.NoError(t, err)
}

// A burst submits five times the worker limit simultaneously. Resubmit only
// rejected requests after each wave drains. Time the entire batch, including
// every rejection, resubmission, durable write and terminal notification.
func BenchmarkServiceBurst(b *testing.B) {
	const burst = 5 * maxWorkers
	s := jobService(b, b.TempDir(), func(context.Context, string) bool { return true })
	req := fullPolicy()
	var elapsed []time.Duration
	b.ReportAllocs()
	for b.Loop() {
		start := time.Now()
		pending := make([]string, burst)
		for i := range pending {
			pending[i] = fmt.Sprintf("%d-%d", len(elapsed), i)
		}
		for len(pending) > 0 {
			retry := make(chan string, len(pending))
			var wg sync.WaitGroup
			for _, key := range pending {
				wg.Go(func() {
					job, err := s.Submit(b.Context(), "alpha", key, req)
					if err == ErrBusy {
						retry <- key
						return
					}
					if err != nil {
						b.Error(err)
						return
					}
					ch, err := s.Events(b.Context(), "alpha", job.ID)
					if err != nil {
						b.Error(err)
						return
					}
					for job = range ch {
					}
					if job.Status != "succeeded" {
						b.Error(job.Status)
					}
				})
			}
			wg.Wait()
			close(retry)
			if len(retry) == len(pending) {
				b.Fatal("no jobs admitted")
			}
			pending = pending[:0]
			for key := range retry {
				pending = append(pending, key)
			}
		}
		elapsed = append(elapsed, time.Since(start))
	}
	slices.Sort(elapsed)
	b.ReportMetric(float64(elapsed[(95*len(elapsed)-1)/100])/float64(time.Millisecond), "ms/p95")
	b.ReportMetric(burst, "jobs/burst")
}

func BenchmarkServiceReplay(b *testing.B) {
	var probes atomic.Int64
	s := jobService(b, b.TempDir(), func(context.Context, string) bool {
		probes.Add(1)
		return true
	})
	req := fullPolicy()
	job, err := s.Submit(b.Context(), "alpha", "replay", req)
	require.NoError(b, err)
	events, err := s.Events(b.Context(), "alpha", job.ID)
	require.NoError(b, err)
	for job = range events {
	}
	require.Equal(b, "succeeded", job.Status)
	slices.Reverse(req.Rules)
	var hits int
	for b.Loop() {
		got, err := s.Submit(b.Context(), "alpha", "replay", req)
		if err != nil || got.ID != job.ID || got.AuditChecksum != job.AuditChecksum || got.PlanDigest != job.PlanDigest {
			b.Fatal("replay did not reproduce the original job")
		}
		hits++
	}
	require.EqualValues(b, 1, probes.Load())
	b.ReportMetric(100*float64(hits)/float64(b.N), "percent-replayed")
}

func TestCancelQueuedRequestDoesNotConsumeKey(t *testing.T) {
	s := jobService(t, t.TempDir(), func(context.Context, string) bool { return true })
	// Reserve the rule budget without relying on external provider timing.
	s.mu.Lock()
	s.activeRules = maxActiveRules
	s.mu.Unlock()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := s.submit(ctx, "alpha", "canceled", servicePolicy(), true)
		result <- err
	}()
	require.Eventually(t, func() bool { s.mu.Lock(); defer s.mu.Unlock(); return len(s.waiters) == 1 }, time.Second, time.Millisecond)
	cancel()
	require.ErrorIs(t, <-result, context.Canceled)
	s.mu.Lock()
	pending := len(s.waiters)
	s.activeRules = 0
	s.mu.Unlock()
	require.Zero(t, pending)
	_, err := s.Get("alpha", digest("alpha", "canceled"))
	require.ErrorIs(t, err, ErrNotFound)
}

func TestCachedReplayOwnsPlansAndChecksStorage(t *testing.T) {
	s := jobService(t, t.TempDir(), func(context.Context, string) bool { return true })
	req := servicePolicy()
	first, err := s.Submit(t.Context(), "alpha", "cached", req)
	require.NoError(t, err)
	want := history(t, s, "alpha", first.ID)[2]
	replay, err := s.Submit(t.Context(), "alpha", "cached", req)
	require.NoError(t, err)
	replay.Plan.Rules[0].Action = "changed"
	got, err := s.Get("alpha", first.ID)
	require.NoError(t, err)
	require.Equal(t, want, got)
	got.Plan.Rules[0].CIDR = "changed"
	require.Equal(t, want, history(t, s, "alpha", first.ID)[2])
	slot := []byte(digest("alpha", first.ID))
	data, err := s.db.Get(slot, nil)
	require.NoError(t, err)
	damaged := strings.Replace(string(data), want.AuditChecksum, strings.Repeat("0", 64), 1)
	require.NotEqual(t, string(data), damaged)
	require.NoError(t, s.db.Put(slot, []byte(damaged), nil))
	_, err = s.Get("alpha", first.ID)
	require.ErrorIs(t, err, ErrUnavailable)
}
