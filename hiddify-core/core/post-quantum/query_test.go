package hybrid

import (
	"cmp"
	"context"
	"math/rand/v2"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func makeSource(t testing.TB, name string, ids ...int32) *source {
	t.Helper()
	s := &source{sourceSpec: sourceSpec{Name: name, Kind: "negotiated"}}
	for i, id := range ids {
		require.NoError(t, s.add(Observation{id, 1000 - int64(i), groups[1], "tcp"}))
	}
	require.NoError(t, s.build())
	return s
}

// This reference deliberately scans and sorts every permitted hit. It is
// independent of bitmap rank lookup and the early termination rule.
func reference(sources []authorizedSource, q Query) []key {
	scores := map[int32]float64{}
	for _, s := range sources {
		var rank uint32
		for i, r := range s.rows {
			if !s.allowed.has(i) || q.Group != "" && groups[r.group] != q.Group || q.Transport != "" && transports[r.transport] != q.Transport ||
				r.at < q.FromMS || q.UntilMS != 0 && r.at >= q.UntilMS {
				continue
			}
			rank++
			scores[r.id] += 1 / (60 + float64(rank))
		}
	}
	out := make([]key, 0, len(scores))
	for id, score := range scores {
		out = append(out, key{score, id})
	}
	slices.SortFunc(out, func(a, b key) int {
		if a.Score != b.Score {
			return cmp.Compare(b.Score, a.Score)
		}
		return cmp.Compare(a.Subject, b.Subject)
	})
	return out
}

func TestFederationMatchesExhaustiveRanking(t *testing.T) {
	rng := rand.New(rand.NewPCG(20, 26))
	var sources []*source
	for _, name := range []string{"east", "west"} {
		s := &source{sourceSpec: sourceSpec{Name: name, Kind: "negotiated"}}
		for i, id := range rng.Perm(427) {
			require.NoError(t, s.add(Observation{int32(id + 1), int64(1000 - i), groups[1+rng.IntN(3)], transports[rng.IntN(2)]}))
		}
		require.NoError(t, s.build())
		sources = append(sources, s)
	}
	src, err := authorize(sources, []interval{{5, 119}, {130, 398}})
	require.NoError(t, err)
	dir := t.TempDir()
	for _, q := range []Query{
		{Limit: 9}, {Limit: 7, Group: groups[2], Transport: "quic", FromMS: 616, UntilMS: 976},
		{Limit: 5, FromMS: 873, UntilMS: 937}, {Limit: 3, Group: "X25519"},
	} {
		expected := reference(src, q)
		for _, budget := range []int{1, DefaultBudget} {
			var after key
			got := []key{}
			for {
				page, next, err := search(t.Context(), src, q, after, false, dir, budget)
				require.NoError(t, err)
				require.Equal(t, budget == 1, page.Spilled)
				require.LessOrEqual(t, len(page.Hits), q.Limit)
				for _, hit := range page.Hits {
					got = append(got, key{hit.Score, hit.Subject})
				}
				if next.Subject == 0 {
					break
				}
				require.NotEqual(t, after, next)
				after = next
			}
			require.Equal(t, expected, got)
			files, err := os.ReadDir(dir)
			require.NoError(t, err)
			require.Empty(t, files)
		}
	}
}

func TestNoRankLeakOrFallbackWidening(t *testing.T) {
	a := makeSource(t, "live", 1, 2, 3)
	a.RequiresPool = true
	b := makeSource(t, "local", 3, 2, 4)
	src, err := authorize([]*source{a, b}, []interval{{2, 2}, {4, 4}})
	require.NoError(t, err)
	q := Query{Version: Version, Limit: 10}
	page, _, err := search(t.Context(), src, q, key{}, false, "", DefaultBudget)
	require.NoError(t, err)
	require.Len(t, page.Hits, 2)
	require.Equal(t, int32(2), page.Hits[0].Subject)
	require.Equal(t, 2.0/61.0, page.Hits[0].Score)
	for _, e := range page.Hits[0].Evidence {
		require.Equal(t, int32(1), e.Rank)
	}
	page, _, err = search(t.Context(), src, q, key{}, true, "", DefaultBudget)
	require.NoError(t, err)
	require.True(t, page.Degraded)
	require.Len(t, page.Hits[0].Evidence, 1)
	require.Equal(t, "local", page.Hits[0].Evidence[0].Source)
	q.Sources = []string{"live"}
	page, _, err = search(t.Context(), src, q, key{}, true, "", DefaultBudget)
	require.NoError(t, err)
	require.Empty(t, page.Hits)
	denied, err := authorize([]*source{a}, nil)
	require.NoError(t, err)
	page, _, err = search(t.Context(), denied, q, key{}, false, "", DefaultBudget)
	require.NoError(t, err)
	require.Empty(t, page.Hits)
	ctx, stop := context.WithCancel(t.Context())
	stop()
	dir := t.TempDir()
	_, _, err = search(ctx, src, q, key{}, false, dir, 1)
	require.ErrorIs(t, err, context.Canceled)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Empty(t, entries)
}

func TestSparseAndDenseSources(t *testing.T) {
	dense := makeSource(t, "recent", 1, 2)
	sparse := makeSource(t, "archive", maxRows, 1)
	require.Nil(t, sparse.position)
	src, err := authorize([]*source{dense, sparse}, []interval{{1, 2}, {maxRows, maxRows}})
	require.NoError(t, err)
	page, _, err := search(t.Context(), src, Query{Version: Version, Limit: 3}, key{}, false, t.TempDir(), DefaultBudget)
	require.NoError(t, err)
	require.Len(t, page.Hits, 3)
	require.EqualValues(t, 1, page.Hits[0].Subject)
	require.Len(t, page.Hits[0].Evidence, 2)
	require.EqualValues(t, maxRows, page.Hits[1].Subject)
	require.EqualValues(t, 2, page.Hits[2].Subject)
}

func BenchmarkFederation10M(b *testing.B) {
	const n = maxRows / 2
	var sources []*source
	for i, name := range []string{"configured", "negotiated"} {
		s := &source{sourceSpec: sourceSpec{Name: name, Kind: name}, rows: make([]row, 0, n)}
		for j := range n {
			id := int32(j + 1)
			if i == 1 {
				id = int32(n - j)
			}
			group := "X25519MLKEM768"
			if (j+i)%4 == 0 {
				group = "X25519"
			}
			transport := "tcp"
			if (j+i)%3 == 0 {
				transport = "quic"
			}
			if s.add(Observation{id, int64(n - j), group, transport}) != nil {
				b.Fatal("invalid test source")
			}
		}
		require.NoError(b, s.build())
		sources = append(sources, s)
	}
	src, err := authorize(sources, []interval{{100001, 2850000}, {3200000, 4900000}})
	require.NoError(b, err)
	q := Query{Version: Version, Limit: 100, Group: "X25519MLKEM768", Transport: "tcp", FromMS: 10001, UntilMS: 4950000}
	timings := make([]time.Duration, b.N)
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		start := time.Now()
		page, next, err := search(b.Context(), src, q, key{}, false, "", DefaultBudget)
		timings[i] = time.Since(start)
		if err != nil || len(page.Hits) != q.Limit || next.Subject == 0 {
			b.Fatal("bad query result", err)
		}
	}
	b.StopTimer()
	slices.Sort(timings)
	b.ReportMetric(float64(timings[(95*len(timings)-1)/100])/float64(time.Millisecond), "ms/p95")
}

func TestSeekAcrossFilteredWords(t *testing.T) {
	var ids []int32
	for i := int32(1); i <= 700; i++ {
		ids = append(ids, i)
	}
	src, err := authorize([]*source{makeSource(t, "a", ids...), makeSource(t, "b", ids[300:401]...)}, []interval{{3, 65}, {280, 320}, {432, 650}})
	require.NoError(t, err)
	q := Query{Limit: 13}
	keys := reference(src, q)
	for _, budget := range []int{1, DefaultBudget} {
		for _, offset := range []int{0, 17, 62, 63, 64, 100, 190, len(keys) - 2, len(keys) - 1} {
			page, _, err := search(t.Context(), src, q, keys[offset], false, t.TempDir(), budget)
			require.NoError(t, err)
			var got []key
			for _, hit := range page.Hits {
				got = append(got, key{hit.Score, hit.Subject})
			}
			require.True(t, slices.Equal(keys[offset+1:min(offset+1+q.Limit, len(keys))], got))
		}
	}
}

// Both feeds include the same authorized subjects, so paging through a
// large common prefix exercises the cursor bound and cross-feed lookups.
func BenchmarkDeepCursor10M(b *testing.B) {
	const count = maxRows / 2
	const cursor = int32(count * 9 / 10)
	var sources []*source
	for _, kind := range []string{"configured", "negotiated"} {
		s := &source{sourceSpec: sourceSpec{Name: kind, Kind: kind}, rows: make([]row, 0, count)}
		for i := 1; i <= count; i++ {
			if err := s.add(Observation{int32(i), int64(count - i + 1), "X25519MLKEM768", "tcp"}); err != nil {
				b.Fatal(err)
			}
		}
		require.NoError(b, s.build())
		sources = append(sources, s)
	}
	src, err := authorize(sources, []interval{{1, count}})
	require.NoError(b, err)
	q := Query{Version: Version, Limit: 100, Group: "X25519MLKEM768", Transport: "tcp", FromMS: 1, UntilMS: count + 1}
	after := key{2 * weight(uint32(cursor)), cursor}
	var timings []time.Duration
	b.ReportAllocs()
	for b.Loop() {
		start := time.Now()
		page, _, err := search(b.Context(), src, q, after, false, "", DefaultBudget)
		timings = append(timings, time.Since(start))
		if err != nil || len(page.Hits) != q.Limit || page.Hits[0].Subject != cursor+1 || page.Hits[q.Limit-1].Subject != cursor+int32(q.Limit) {
			b.Fatal("unexpected ranked page", err)
		}
	}
	slices.Sort(timings)
	b.ReportMetric(float64(timings[(95*len(timings)-1)/100])/float64(time.Millisecond), "ms/p95")
}
