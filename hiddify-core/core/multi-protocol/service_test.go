package mesh

import (
	"bytes"
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func openTestService(t *testing.T, dir string, exec Executor) *Service {
	t.Helper()
	s, err := NewService(dir, exec)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	return s
}

func TestConcurrentSubmissionsSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req := Request{Version: Version, Nodes: []Node{{ID: "exit", Protocol: "vless", Profile: "local"}}}
	var calls atomic.Int32
	release := make(chan struct{})
	execute := func(ctx context.Context, _ string, _ Plan) error {
		calls.Add(1)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	s := openTestService(t, dir, execute)
	var jobs [24]Job
	var errs [len(jobs)]error
	var wg sync.WaitGroup
	for i := range jobs {
		wg.Go(func() { jobs[i], errs[i] = s.Submit(ctx, "alpha", "same", req) })
	}
	wg.Wait()
	for i := range jobs {
		require.NoError(t, errs[i])
		require.Equal(t, jobs[0].ID, jobs[i].ID)
	}

	events, err := s.Events(ctx, "alpha", jobs[0].ID)
	require.NoError(t, err)
	close(release)
	var history []Job
	for event := range events {
		history = append(history, event)
	}
	require.Len(t, history, 3)
	require.Equal(t, "succeeded", history[2].Status)
	require.NoError(t, s.Close())

	reopened := openTestService(t, dir, execute)
	// A retry after a database restart is a new client request. Do not
	// charge storage close and recovery time to either request deadline.
	retryCtx, cancelRetry := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancelRetry()
	replay, err := reopened.Submit(retryCtx, "alpha", "same", req)
	require.NoError(t, err)
	require.Equal(t, history[2], replay)
	require.EqualValues(t, 1, calls.Load())
	_, err = reopened.Get("beta", replay.ID)
	require.ErrorIs(t, err, ErrNotFound)
	req.Nodes[0].Profile = "changed"
	_, err = reopened.Submit(retryCtx, "alpha", "same", req)
	require.ErrorIs(t, err, ErrConflict)
}

func TestRecoverInterruptedJobAndRejectCorruptCheckpoint(t *testing.T) {
	dir := t.TempDir()
	execute := func(context.Context, string, Plan) error {
		t.Error("unexpected re-execution")
		return nil
	}
	s := openTestService(t, dir, execute)
	req := Request{Version: Version, Nodes: []Node{{ID: "entry", Protocol: "wireguard", Profile: "local"}}}
	plan, err := Compile(req)
	require.NoError(t, err)
	id := digest("alpha\x00key")
	// Simulate the on-disk state following a crash while the job was running.
	record := checkpoint{Plan: plan}
	require.NoError(t, s.save("alpha", id, &record, "queued", "running"))
	require.NoError(t, s.Close())

	reopened := openTestService(t, dir, execute)
	recovered, err := reopened.Submit(t.Context(), "alpha", "key", req)
	require.NoError(t, err)
	require.Equal(t, "failed", recovered.Status)
	require.Equal(t, 3, recovered.Sequence)
	again, err := reopened.Get("alpha", id)
	require.NoError(t, err)
	require.Equal(t, recovered, again)

	key := []byte(digest("alpha") + id)
	data, err := reopened.db.Get(key, nil)
	require.NoError(t, err)
	// Leave the JSON and state transition valid, but invalidate the audit chain.
	require.Contains(t, string(data), recovered.AuditChecksum)
	data = bytes.Replace(data, []byte(recovered.AuditChecksum), []byte(digest("corrupt")), 1)
	require.NoError(t, reopened.db.Put(key, data, nil))
	_, err = reopened.Submit(t.Context(), "alpha", "key", req)
	require.ErrorIs(t, err, ErrUnavailable)
}

func TestValidationDeadlineAndLateResult(t *testing.T) {
	for _, cooperative := range []bool{true, false} {
		release := make(chan struct{})
		returned := make(chan struct{})
		svc := openTestService(t, t.TempDir(), func(ctx context.Context, _ string, plan Plan) error {
			defer close(returned)
			if cooperative {
				<-ctx.Done()
				return ctx.Err()
			}
			select {
			case <-release:
			case <-time.After(2 * time.Second):
			}
			plan.Nodes[0].ID = "late"
			return nil
		})
		req := Request{Version: Version, Nodes: []Node{{ID: "exit", Protocol: "vless", Profile: "local"}}}
		start := time.Now()
		job, err := svc.Submit(t.Context(), "alpha", "deadline", req)
		require.NoError(t, err)
		events, err := svc.Events(t.Context(), "alpha", job.ID)
		require.NoError(t, err)
		for job = range events {
		}
		close(release)
		require.Less(t, time.Since(start), 500*time.Millisecond)
		require.Equal(t, "degraded", job.Status)
		require.True(t, job.DegradedFallbackUsed)
		<-returned
		replay, err := svc.Submit(t.Context(), "alpha", "deadline", req)
		require.NoError(t, err)
		require.Equal(t, job, replay)
	}
}
