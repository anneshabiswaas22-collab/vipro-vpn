package zerotrust

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// Live streams reuse one immutable terminal event per job. Decoding clients
// can read it concurrently while a Go consumer edits its own private copy.
func TestSharedProgressFrames(t *testing.T) {
	release := make(chan struct{})
	s := jobService(t, t.TempDir(), func(ctx context.Context, _ string) bool {
		select {
		case <-ctx.Done():
			return false
		case <-release:
			return true
		}
	})
	tr := &transport{service: s}
	job, err := s.Submit(t.Context(), "one", "key", servicePolicy())
	require.NoError(t, err)
	a, err := tr.watch(t.Context(), "one", job.ID)
	require.NoError(t, err)
	b, err := tr.watch(t.Context(), "one", job.ID)
	require.NoError(t, err)
	native, err := s.Events(t.Context(), "one", job.ID)
	require.NoError(t, err)
	close(release)

	var event *progressEvent
	for event = range a {
	}
	require.Equal(t, "succeeded", event.job.Status)
	var other *progressEvent
	for other = range b {
	}
	require.Same(t, event, other)
	for got := range native {
		if got.Plan != nil {
			got.Plan.Rules[0].Action = "block"
		}
	}
	require.Equal(t, "direct", event.job.Plan.Rules[0].Action)
	for _, encode := range []func() ([]byte, error){event.sseFrame, event.grpcFrame} {
		var frames [8][]byte
		var errs [8]error
		var wg sync.WaitGroup
		for i := range frames {
			wg.Go(func() { frames[i], errs[i] = encode() })
		}
		wg.Wait()
		for i := range frames {
			require.NoError(t, errs[i])
			require.Contains(t, string(frames[i]), event.job.AuditChecksum)
			require.Same(t, &frames[0][0], &frames[i][0])
		}
	}
}
