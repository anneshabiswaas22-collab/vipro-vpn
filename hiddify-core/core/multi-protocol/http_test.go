package mesh

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const httpInput = `{"version":"internal.core.v1","nodes":[{"id":"a","protocol":"vless","profile":"private"}]}`

func meshPOST(body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, Path, strings.NewReader(body))
	r.Header.Set("Idempotency-Key", "one")
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	return r
}

func TestHTTPFailsClosed(t *testing.T) {
	for _, auth := range []func(*http.Request) (string, bool){
		nil,
		func(*http.Request) (string, bool) { return "", true },
		func(*http.Request) (string, bool) { return "tenant", false },
	} {
		h := NewHandler(nil, auth)
		for _, r := range []*http.Request{
			meshPOST(httpInput),
			httptest.NewRequest("GET", Path+"/job", nil),
			httptest.NewRequest("GET", Path+"/job/events", nil),
		} {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			require.Equal(t, 401, w.Code)
			require.Equal(t, "Bearer", w.Header().Get("WWW-Authenticate"))
			require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
		}
	}
}

func TestHTTPRejectsInvalidRequestsBeforeDispatch(t *testing.T) {
	h := NewHandler(nil, func(*http.Request) (string, bool) { return "alpha", true })
	for _, tc := range []struct {
		r      *http.Request
		status int
		header string
		values []string
	}{
		{meshPOST(httpInput), 401, "Authorization", []string{"a", "b"}},
		{meshPOST(httpInput), 400, "Idempotency-Key", nil},
		{meshPOST(httpInput), 400, "Idempotency-Key", []string{"a", "b"}},
		{meshPOST(httpInput), 400, "Idempotency-Key", []string{"with spaces"}},
		{meshPOST(httpInput), 415, "Content-Type", []string{"text/plain"}},
		{meshPOST(httpInput), 415, "Content-Type", []string{"application/json;charset=utf-16"}},
		{meshPOST(strings.Repeat(" ", MaxRequestBytes+1)), 413, "", nil},
		{meshPOST(strings.Replace(httpInput, "v1", "v2", 1)), 400, "", nil},
		{meshPOST(httpInput + "{}"), 400, "", nil},
		{httptest.NewRequest("GET", Path, nil), 405, "", nil},
		{httptest.NewRequest("DELETE", Path+"/job", nil), 405, "", nil},
		{httptest.NewRequest("GET", Path+"/job/events/x", nil), 404, "", nil},
		{httptest.NewRequest("GET", Path+"/job/events", nil), 400, "Last-Event-Id", []string{"-1"}},
		{httptest.NewRequest("GET", Path+"/job/events", nil), 400, "Last-Event-Id", []string{"1", "2"}},
	} {
		if tc.header != "" {
			tc.r.Header[tc.header] = tc.values
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, tc.r)
		require.Equal(t, tc.status, w.Code, "%s %s %v", tc.r.Method, tc.r.URL, tc.values)
		require.NotContains(t, w.Body.String(), "private")
	}
}

func TestHTTPServiceErrorEnvelope(t *testing.T) {
	for err, status := range map[error]int{
		ErrNotFound: 404, ErrConflict: 409, ErrInvalid: 400, ErrBusy: 429,
		ErrUnavailable: 503, context.DeadlineExceeded: 503, context.Canceled: 503, fmt.Errorf("secret"): 500,
	} {
		w := httptest.NewRecorder()
		serviceError(w, fmt.Errorf("secret: %w", err))
		require.Equal(t, status, w.Code)
		require.NotContains(t, w.Body.String(), "secret")
		var body map[string]any
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		require.NotEmpty(t, body["code"])
		require.NotEmpty(t, body["correlation_id"])
		require.Equal(t, w.Header().Get("X-Correlation-ID"), body["correlation_id"])
		require.Equal(t, status == 429 || status >= 500, body["retryable"])
		require.Equal(t, false, body["degraded_fallback_used"])
	}
}

type liveRecorder struct {
	*httptest.ResponseRecorder
	release chan struct{}
}

func (w *liveRecorder) Flush() {
	if !w.Flushed {
		close(w.release)
	}
	w.ResponseRecorder.Flush()
}

func TestHTTPStreamsProgressBeforeCompletionAndResumes(t *testing.T) {
	// The executor cannot finish until the handler flushes a nonterminal event.
	out := &liveRecorder{httptest.NewRecorder(), make(chan struct{})}
	service, err := NewService(t.TempDir(), func(ctx context.Context, _ string, _ Plan) error {
		select {
		case <-out.release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, service.Close()) })
	h := NewHandler(service, func(*http.Request) (string, bool) { return "alpha", true })
	start := httptest.NewRecorder()
	h.ServeHTTP(start, meshPOST(httpInput))
	require.Equal(t, 202, start.Code)
	var job Job
	require.NoError(t, json.Unmarshal(start.Body.Bytes(), &job))
	location := start.Header().Get("Location")
	require.Equal(t, Path+"/"+job.ID, location)
	conflict := httptest.NewRecorder()
	h.ServeHTTP(conflict, meshPOST(strings.Replace(httpInput, "private", "different", 1)))
	require.Equal(t, http.StatusConflict, conflict.Code)

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	stream := httptest.NewRequestWithContext(ctx, "GET", location+"/events", nil)
	h.ServeHTTP(out, stream)
	require.True(t, out.Flushed)
	frames := strings.Split(strings.TrimSuffix(out.Body.String(), "\n\n"), "\n\n")
	require.Len(t, frames, 3)
	for i, status := range []string{"queued", "running", "succeeded"} {
		prefix := fmt.Sprintf("id: %d\nevent: %s\ndata: ", i+1, EventName)
		require.True(t, strings.HasPrefix(frames[i], prefix))
		var event Job
		require.NoError(t, json.Unmarshal([]byte(strings.TrimPrefix(frames[i], prefix)), &event))
		require.Equal(t, status, event.Status)
		require.Equal(t, job.ID, event.ID)
	}
	last := httptest.NewRecorder()
	stream.Header.Set("Last-Event-ID", "2")
	h.ServeHTTP(last, stream)
	require.Equal(t, frames[2]+"\n\n", last.Body.String())
	end := httptest.NewRecorder()
	stream.Header.Set("Last-Event-ID", "3")
	h.ServeHTTP(end, stream)
	require.Equal(t, http.StatusNoContent, end.Code)
	require.Empty(t, end.Body.String())
}
