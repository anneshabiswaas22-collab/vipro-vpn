package hybrid

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A deep cursor directly before a word boundary must preserve tied scores,
// excluded subjects and the final short page on both query paths.
func TestDeepCursorReturnsOnlyTheAuthorizedSuffix(t *testing.T) {
	left, right := make([]int32, 960), make([]int32, 960)
	for i := range left {
		left[i] = int32(i + 1)
		right[i] = int32(i^1) + 1
	}
	src, err := authorize([]*source{makeSource(t, "left", left...), makeSource(t, "right", right...)}, []interval{{1, 832}, {837, 896}, {900, 960}})
	require.NoError(t, err)
	q := Query{Version: Version, Limit: 17}
	oracle := reference(src, q)
	for _, offset := range []int{830, 831, 832, len(oracle) - 5, len(oracle) - 1} {
		for _, budget := range []int{1, DefaultBudget} {
			page, _, err := search(t.Context(), src, q, oracle[offset], false, t.TempDir(), budget)
			require.NoError(t, err)
			want := oracle[offset+1 : min(len(oracle), offset+1+q.Limit)]
			require.Len(t, page.Hits, len(want))
			for i, h := range page.Hits {
				require.Equal(t, want[i], key{h.Score, h.Subject})
			}
		}
	}
}
