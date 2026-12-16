package automated

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
)

func openTest(t testing.TB, dir string) *Service {
	t.Helper()
	s, err := Open(dir)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	return s
}

func update(clock uint64, state string) Update {
	return Update{Version, "north", clock, state}
}

func snapshot(t testing.TB, s *Service, tenant string) Snapshot {
	t.Helper()
	got, err := s.Snapshot(tenant)
	require.NoError(t, err)
	return got
}

func TestConvergenceAndFallback(t *testing.T) {
	s := openTest(t, t.TempDir())
	reports := []struct {
		src string
		u   Update
	}{
		{"a", update(4, "STARTED")}, {"b", update(3, "STOPPED")},
		{"c", update(4, "NO_AVAILABLE_PROXIES")}, {"d", update(4, "NO_AVAILABLE_PROXIES")},
		{"a", Update{Version, "east", 1, "STARTED"}},
	}
	for _, i := range []int{0, 1, 2, 3, 4} {
		for _, j := range []int{0, 1, 2, 3, 4} {
			x := reports[(i+j)%len(reports)]
			_, err := s.Apply(t.Context(), fmt.Sprint(i), x.src, fmt.Sprint(j), x.u)
			require.NoError(t, err)
		}
	}
	want := snapshot(t, s, "0")
	require.Equal(t, []Entry{
		{Group: "east", Source: "a", Clock: 1, State: "STARTED", Available: true},
		{Group: "north", Source: "d", Clock: 4, State: "NO_AVAILABLE_PROXIES", DegradedFallbackUsed: true},
	}, want.Groups)
	for _, tenant := range []string{"1", "2", "3", "4"} {
		got := snapshot(t, s, tenant)
		require.Equal(t, want.Groups, got.Groups)
		require.Equal(t, want.StateDigest, got.StateDigest)
		require.NotEqual(t, want.AuditChecksum, got.AuditChecksum)
	}
	for status, u := range map[string]Update{"unchanged": update(4, "NO_AVAILABLE_PROXIES"), "superseded": update(3, "STARTED")} {
		got, err := s.Apply(t.Context(), "0", "d", status, u)
		require.NoError(t, err)
		require.Equal(t, status, got.Status)
		require.Equal(t, want.Head, got.Head)
	}
	want.Groups[0].State = "tampered"
	require.Equal(t, "STARTED", snapshot(t, s, "0").Groups[0].State)
}

func TestConcurrentReplaysAndCompaction(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	type result struct {
		r   Receipt
		err error
	}
	var results [32]result
	var wg sync.WaitGroup
	for i := range results {
		wg.Go(func() {
			results[i].r, results[i].err = s.Apply(t.Context(), "red", "sender", "first", update(1, "STARTED"))
		})
	}
	wg.Wait()
	first := results[0].r
	for _, got := range results {
		require.NoError(t, got.err)
		require.Equal(t, first, got.r)
	}
	require.Equal(t, uint64(1), first.Revision)
	require.Equal(t, "applied", first.Status)
	_, err := s.Apply(t.Context(), "red", "other", "first", update(1, "STARTED"))
	require.ErrorIs(t, err, ErrConflict)
	blue, err := s.Apply(t.Context(), "blue", "sender", "first", update(1, "STOPPED"))
	require.NoError(t, err)
	require.NotEqual(t, first.ID, blue.ID)
	require.Equal(t, "STOPPED", snapshot(t, s, "blue").Groups[0].State)
	for i := 2; i <= maxTail+2; i++ {
		_, err := s.Apply(t.Context(), "red", "sender", fmt.Sprint(i), update(uint64(i), "WAITING"))
		require.NoError(t, err)
	}
	require.Len(t, s.rooms["red"].Tail, 2)
	require.Equal(t, uint64(maxTail), s.rooms["red"].Base.Revision)
	want := snapshot(t, s, "red")
	require.NoError(t, s.Close())
	s = openTest(t, dir)
	replay, err := s.Apply(t.Context(), "red", "sender", "first", update(1, "STARTED"))
	require.NoError(t, err)
	require.Equal(t, first, replay)
	require.Equal(t, want, snapshot(t, s, "red"))
}

func TestReserveCoreSlotAndInvalidateOnRestart(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	for i := range maxGroups {
		id := fmt.Sprint(i)
		_, err := s.Apply(t.Context(), "red", "sender", id, Update{Version, id, 1, "STARTED"})
		require.NoError(t, err)
	}
	_, err := s.Apply(t.Context(), "red", "sender", "full", update(1, "STARTED"))
	require.ErrorIs(t, err, ErrBusy)
	require.NoError(t, s.ObserveCore("red", "STARTED"))
	require.NoError(t, s.ObserveCore("red", "STARTED"))
	require.ErrorIs(t, s.ObserveCore("red", "UNKNOWN"), ErrInvalid)
	require.Equal(t, uint64(maxGroups+1), snapshot(t, s, "red").Revision)
	require.NoError(t, s.Close())
	s = openTest(t, dir)
	got := snapshot(t, s, "red")
	require.Equal(t, uint64(2*maxGroups+2), got.Revision)
	for _, e := range got.Groups[:maxGroups] {
		require.Equal(t, Unavailable, e.State)
		require.True(t, e.DegradedFallbackUsed)
		require.False(t, e.Available)
		require.Equal(t, uint64(1), e.Clock)
	}
	require.Equal(t, Entry{Group: localCore, Source: localCore, Clock: 2, State: Unavailable, DegradedFallbackUsed: true}, got.Groups[maxGroups])
	_, err = s.Apply(t.Context(), "red", "sender", "full", update(2, "STARTED"))
	require.ErrorIs(t, err, ErrBusy)
}

func TestValidationAndShutdown(t *testing.T) {
	_, openErr := Open("")
	require.ErrorIs(t, openErr, ErrInvalid)
	dir := t.TempDir()
	if os.PathSeparator == '/' {
		require.NoError(t, os.Mkdir(filepath.Join(dir, "connection-state"), 0700))
		require.NoError(t, os.Chmod(filepath.Join(dir, "connection-state"), 0755))
		_, err := Open(dir)
		require.ErrorIs(t, err, ErrInvalid)
	}
	s := openTest(t, t.TempDir())
	good := update(1, "STARTED")
	for _, u := range []Update{update(0, "STARTED"), update(maxClock+1, "STOPPED"), update(1, "bad"), {"v0", "x", 1, "STARTED"}, {Version, "", 1, "WAITING"}, {Version, localCore, 1, "WAITING"}} {
		_, err := s.Apply(t.Context(), "red", "reader", "key", u)
		require.ErrorIs(t, err, ErrInvalid)
	}
	for _, test := range [][3]string{
		{"../blue", "r", "key"}, {"red", "r!", "key"}, {"red", localCore, "key"},
		{"red", "r", ""}, {"red", "r", "with space"}, {"red", "r", strings.Repeat("a", 129)},
	} {
		_, err := s.Apply(t.Context(), test[0], test[1], test[2], good)
		require.ErrorIs(t, err, ErrInvalid)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := s.Apply(ctx, "red", "r", "key", good)
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, initial("red"), snapshot(t, s, "red"))
	require.NoError(t, s.Close())
	_, err = s.Snapshot("red")
	require.ErrorIs(t, err, ErrUnavailable)
	require.ErrorIs(t, s.ObserveCore("red", "STARTED"), ErrUnavailable)
}

func TestCorruptCheckpointsFailClosed(t *testing.T) {
	s := openTest(t, t.TempDir())
	require.NoError(t, s.db.Put([]byte("state/short"), []byte{1}, nil))
	require.NoError(t, s.db.Put([]byte("state/hash"), make([]byte, 80), nil))
	var batch leveldb.Batch
	require.NoError(t, put(&batch, "state/base", checkpoint{}))
	require.NoError(t, put(&batch, "state/chain", checkpoint{
		Base: initial("chain"), Tail: []Change{{Entry: Entry{Group: "group", Source: "a", State: "STOPPED", Clock: 1}, Previous: "broken"}},
	}))
	require.NoError(t, s.db.Write(&batch, nil))
	for _, tenant := range []string{"short", "hash", "base", "chain"} {
		_, err := s.Snapshot(tenant)
		require.ErrorIs(t, err, ErrUnavailable)
	}
	require.Equal(t, initial("ok"), snapshot(t, s, "ok"))
}

func TestRestartRequiresFreshReport(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	first, err := s.Apply(t.Context(), "red", "desktop", "first", update(1, "STARTED"))
	require.NoError(t, err)
	require.NoError(t, s.Close())
	s = openTest(t, dir)
	stale := snapshot(t, s, "red")
	require.Equal(t, first.Revision+1, stale.Revision)
	require.Equal(t, Unavailable, stale.Groups[0].State)
	require.False(t, stale.Groups[0].Available)
	replay, err := s.Apply(t.Context(), "red", "desktop", "first", update(1, "STARTED"))
	require.NoError(t, err)
	require.Equal(t, first, replay)
	delayed, err := s.Apply(t.Context(), "red", "desktop", "late", update(1, "STARTED"))
	require.NoError(t, err)
	require.Equal(t, "superseded", delayed.Status)
	require.NoError(t, s.Close())
	s = openTest(t, dir)
	require.Equal(t, stale, snapshot(t, s, "red"))
	_, err = s.Apply(t.Context(), "red", "desktop", "fresh", update(2, "STARTED"))
	require.NoError(t, err)
	require.True(t, snapshot(t, s, "red").Groups[0].Available)
}
