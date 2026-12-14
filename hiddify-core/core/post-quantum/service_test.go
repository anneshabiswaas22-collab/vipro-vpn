package hybrid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func token(name string) string  { return hash([]byte("test:" + name)) }
func bearer(name string) string { return "Bearer " + token(name) }

func testCatalog() []account {
	readerFor := func(name string, first, last int32) grant {
		return grant{
			TokenHash: hash([]byte(token(name))), ExpiresMS: time.Now().Add(time.Hour).UnixMilli(), Subjects: []interval{{first, last}},
		}
	}
	return []account{
		{Tenant: "red", Key: token("red-key"), Readers: []grant{readerFor("all", 1, 4), readerFor("one", 3, 3)},
			Sources: []sourceSpec{{"profiles", "configured", false}, {"sessions", "negotiated", true}}},
		{Tenant: "blue", Key: token("blue-key"), Readers: []grant{readerFor("blue", 1, 4)}, Sources: []sourceSpec{{"profiles", "configured", false}}},
	}
}

func fixture(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	catalog := testCatalog()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "access.json"), encode(catalog), 0600))
	for _, a := range catalog {
		folder := filepath.Join(dir, a.Tenant)
		require.NoError(t, os.Mkdir(folder, 0700))
		require.NoError(t, os.WriteFile(filepath.Join(folder, "pool.state"), []byte("STARTED\n"), 0600))
		for _, s := range a.Sources {
			start := int32(1)
			if s.RequiresPool {
				start = 2
			}
			f, err := os.OpenFile(filepath.Join(folder, s.Name+".ndjson"), os.O_CREATE|os.O_WRONLY, 0600)
			require.NoError(t, err)
			for i := range int32(3) {
				require.NoError(t, json.NewEncoder(f).Encode(Observation{start + i, int64(1000 - i), groups[1], "tcp"}))
			}
			require.NoError(t, f.Close())
		}
	}
	return dir
}

func openTest(t testing.TB, dir string) *Service {
	t.Helper()
	s, err := Open(dir, DefaultBudget)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	return s
}

func readerFor(s *Service, name string) *reader { return s.authenticate([]string{bearer(name)}) }
func query() Query                              { return Query{Version: Version, Limit: 2} }

func complete(t testing.TB, s *Service, r *reader, key string, q Query) Job {
	t.Helper()
	j, _, err := s.submit(r, key, q)
	require.NoError(t, err)
	s.wg.Wait()
	j, _, err = s.watch(r, j.ID)
	require.NoError(t, err)
	require.Equal(t, "completed", j.last().Status)
	return j
}

func TestIdempotencyAndRestart(t *testing.T) {
	dir := fixture(t)
	s, err := Open(dir, DefaultBudget)
	require.NoError(t, err)
	all := readerFor(s, "all")
	var unique atomic.Int32
	var ids [32]string
	var wg sync.WaitGroup
	for i := range ids {
		wg.Go(func() {
			j, fresh, err := s.submit(all, "first", query())
			if err != nil {
				t.Error(err)
				return
			}
			if fresh {
				unique.Add(1)
			}
			ids[i] = j.ID
		})
	}
	wg.Wait()
	s.wg.Wait()
	require.EqualValues(t, 1, unique.Load())
	for _, id := range ids {
		require.Equal(t, ids[0], id)
	}
	j, _, err := s.watch(all, ids[0])
	require.NoError(t, err)
	require.Len(t, j.Page.Hits, 2)
	require.Equal(t, int32(2), j.Page.Hits[0].Subject)
	require.NotEmpty(t, j.Page.NextCursor)
	require.Len(t, j.Events, 3)
	previous := ""
	for i, e := range j.Events {
		require.Equal(t, previous, e.Previous)
		require.Equal(t, []string{"queued", "running", "completed"}[i], e.Status)
		previous = e.Checksum
		e.Checksum = ""
		require.Equal(t, hash(encode(e)), previous)
	}
	require.Equal(t, hash(encode(j.Page)), j.last().Digest)
	q := query()
	q.Limit = 4
	_, _, err = s.submit(all, "first", q)
	require.ErrorIs(t, err, errConflict)
	require.NoError(t, s.Close())
	s = openTest(t, dir)
	all = readerFor(s, "all")
	replay, fresh, err := s.submit(all, "first", query())
	require.NoError(t, err)
	require.False(t, fresh)
	require.Equal(t, j, replay)
	q = query()
	q.Cursor = j.Page.NextCursor
	page := complete(t, s, all, "page2", q)
	require.Empty(t, page.Page.NextCursor)
	require.Equal(t, int32(1), page.Page.Hits[0].Subject)
	require.Equal(t, int32(4), page.Page.Hits[1].Subject)
	for _, name := range []string{"one", "blue"} {
		other := readerFor(s, name)
		_, _, err := s.watch(other, j.ID)
		require.ErrorIs(t, err, errMissing)
		_, _, err = s.submit(other, "page2", q)
		require.ErrorIs(t, err, errConflict)
	}
	q.Group = "X25519"
	_, _, err = s.submit(all, "changed", q)
	require.ErrorIs(t, err, errConflict)
	q.Group = ""
	q.Cursor = q.Cursor[:len(q.Cursor)-2] + "!!"
	_, _, err = s.submit(all, "invalid", q)
	require.ErrorIs(t, err, errConflict)
}

func TestGrantRotationAndDegradation(t *testing.T) {
	dir := fixture(t)
	s, err := Open(dir, DefaultBudget)
	require.NoError(t, err)
	all := readerFor(s, "all")
	online := complete(t, s, all, "online", query())
	require.False(t, online.Page.Degraded)
	pinned := query()
	pinned.Sources = []string{"profiles"}
	pinned.Cursor = complete(t, s, all, "profiles-1", pinned).Page.NextCursor
	require.NotEmpty(t, pinned.Cursor)
	require.NoError(t, os.WriteFile(all.pool, []byte("NO_AVAILABLE_PROXIES"), 0600))
	start := time.Now()
	local := complete(t, s, all, "offline", query())
	elapsed := time.Since(start)
	t.Logf("offline completion including durable transitions: %v", elapsed)
	require.Less(t, elapsed, 500*time.Millisecond)
	require.True(t, local.Page.Degraded)
	second := complete(t, s, all, "profiles-2", pinned)
	require.False(t, second.Page.Degraded)
	require.Len(t, second.Page.Hits, 1)
	require.EqualValues(t, 3, second.Page.Hits[0].Subject)
	for _, h := range local.Page.Hits {
		require.Len(t, h.Evidence, 1)
		require.Equal(t, "configured", h.Evidence[0].Kind)
	}
	q := query()
	q.Cursor = online.Page.NextCursor
	_, _, err = s.submit(all, "cursor", q)
	require.ErrorIs(t, err, errConflict)
	require.NoError(t, os.WriteFile(all.pool, []byte("STARTED"), 0600))
	old := time.Now().Add(-time.Minute)
	require.NoError(t, os.Chtimes(all.pool, old, old))
	require.True(t, all.degraded(nil))
	require.NoError(t, os.Remove(all.pool))
	require.True(t, all.degraded(nil))
	require.NoError(t, s.Close())
	spec := testCatalog()
	spec[0].Readers[0].Subjects = []interval{{3, 3}}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "access.json"), encode(spec), 0600))
	s = openTest(t, dir)
	r := readerFor(s, "all")
	_, _, err = s.watch(r, online.ID)
	require.ErrorIs(t, err, errMissing)
	reduced := complete(t, s, r, "online", query())
	require.NotEqual(t, online.ID, reduced.ID)
	require.Len(t, reduced.Page.Hits, 1)
	require.Equal(t, int32(3), reduced.Page.Hits[0].Subject)
}

func TestIntegrityAndInterruption(t *testing.T) {
	s := openTest(t, fixture(t))
	r := readerFor(s, "all")
	j := complete(t, s, r, "audit", query())
	key := []byte(r.scope + "/" + j.ID)
	raw, err := s.db.Get(key, nil)
	require.NoError(t, err)
	raw[len(raw)-1] ^= 1
	require.NoError(t, s.db.Put(key, raw, nil))
	_, _, err = s.watch(r, j.ID)
	require.ErrorIs(t, err, errUnavailable)
	_, _, err = s.submit(r, "audit", query())
	require.ErrorIs(t, err, errUnavailable)
	partial := Job{ID: token("orphan"), RequestHash: "digest"}
	partial.advance("queued", false, nil)
	require.NoError(t, s.save(r, partial))
	failed, _, err := s.watch(r, partial.ID)
	require.NoError(t, err)
	require.Equal(t, "interrupted", failed.last().Status)
	require.Nil(t, failed.Page)
	s.counts[r.scope] = 4
	_, _, err = s.submit(r, "full", query())
	require.ErrorIs(t, err, errBusy)
}

func TestCatalogAndValidation(t *testing.T) {
	dir := fixture(t)
	_, err := Open(dir, MaxBudget+1)
	require.ErrorIs(t, err, ErrInvalid)
	for _, bad := range []func([]account){
		func(a []account) { a[0].Tenant = "../red" },
		func(a []account) { a[0].Sources[0].Name = "../private" },
		func(a []account) { a[0].Readers[0].Subjects = []interval{{4, 1}} },
		func(a []account) { a[1].Readers[0].TokenHash = a[0].Readers[0].TokenHash },
		func(a []account) { a[0].Key = "weak" },
		func(a []account) { a[0].Sources[0].Kind = "unknown" },
	} {
		spec := testCatalog()
		bad(spec)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "access.json"), encode(spec), 0600))
		_, err := Open(dir, DefaultBudget)
		require.ErrorIs(t, err, ErrInvalid)
	}
	dir = fixture(t)
	path := filepath.Join(dir, "red", "profiles.ndjson")
	require.NoError(t, os.Chmod(path, 0644))
	_, err = Open(dir, DefaultBudget)
	require.ErrorIs(t, err, ErrInvalid)
	require.NoError(t, os.Chmod(path, 0600))
	for _, bad := range []string{
		`{"subject":1,"observed_ms":1,"group":"X25519","transport":"tcp","key":"private"}`,
		strings.Repeat("a", 1100),
		string(encode(Observation{1, 2, "X25519", "tcp"})) + "\n" + string(encode(Observation{1, 1, "X25519", "tcp"})),
	} {
		require.NoError(t, os.WriteFile(path, []byte(bad), 0600))
		_, err := Open(dir, DefaultBudget)
		require.ErrorIs(t, err, ErrInvalid)
	}
	for _, o := range []Observation{{0, 1, "X25519", "tcp"}, {1, 0, "X25519", "tcp"}, {1, 1, "invalid", "tcp"}, {1, 1, "X25519", "private"}} {
		require.ErrorIs(t, o.Validate(), ErrInvalid)
	}
}
