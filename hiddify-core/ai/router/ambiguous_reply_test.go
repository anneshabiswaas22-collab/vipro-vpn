package router

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEscapedDuplicateProviderKeysNeverDispatchAgain(t *testing.T) {
	for _, pair := range [][2]string{
		{`"choices":`, `"cho\u0069ces":[],"choices":`},
		{`"content":`, `"cont\u0065nt":"other","content":`},
		{`"total_tokens":`, `"total_\u0074okens":1,"total_tokens":`},
	} {
		reply := strings.Replace(validReply, pair[0], pair[1], 1)
		require.NotEqual(t, validReply, reply)
		calls := 0
		a := fixture(func(*http.Request) (*http.Response, error) {
			calls++
			return response(http.StatusOK, reply)
		})
		a.byok = newUpstream(endpoint(), a.primary.client)
		got := check(t, a, validRequest, http.StatusOK)
		require.Equal(t, 1, calls)
		require.Equal(t, "local", got.Route)
		require.Equal(t, "OWN04_OUTPUT_REJECTED", got.Code)
		require.False(t, got.Retryable)
	}
}
