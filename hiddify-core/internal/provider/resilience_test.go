package provider

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestBreakerUsesSlidingWindow(t *testing.T) {
	var l Circuit
	now := time.Now()

	for range 4 {
		l.Failed(now)
	}
	l.Failed(now.Add(30 * time.Second))
	require.Len(t, l.failures, 1)
	require.True(t, l.probeAt.IsZero())
}

func TestOneProbeWhileOpen(t *testing.T) {
	var c Circuit
	now := time.Now()
	require.True(t, c.Ready(t.Context(), now, nil))
	for range 6 {
		c.Failed(now)
	}
	require.False(t, c.Ready(t.Context(), now, nil))
	now = now.Add(15 * time.Second)
	require.False(t, c.Ready(t.Context(), now, func(context.Context) bool {
		require.False(t, c.Ready(t.Context(), now.Add(time.Minute), nil))
		return false
	}))
	require.False(t, c.Ready(t.Context(), now, nil))
	require.True(t, c.Ready(t.Context(), now.Add(15*time.Second), func(context.Context) bool { return true }))
	require.True(t, c.Ready(t.Context(), now, nil))
}

func TestJitter(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, Jitter(ctx, 0), context.Canceled)
	require.NoError(t, Jitter(t.Context(), 0))
}
