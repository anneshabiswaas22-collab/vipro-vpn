package zerotrust

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const httpPolicy = `{"version":"internal.core.v1","rules":[{"cidr":"192.0.2.0/24","action":"tunnel"}]}`

func testAccess(token string) (string, bool, bool) {
	switch token {
	case "writer", "reader":
		return "alpha", token == "writer", true
	case "other":
		return "beta", true, true
	default:
		return "", false, false
	}
}

func transportService(t testing.TB) *Service {
	t.Helper()
	s, err := NewService(t.TempDir(), func(context.Context, string) bool { return true })
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	return s
}

func postPolicy(body string) *http.Request {
	r := httptest.NewRequest("POST", Path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	r.Header.Set("Idempotency-Key", "test-key")
	r.Header.Set("Authorization", "Bearer writer")
	return r
}

func executeHTTP(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestHTTPAuthorizationAndValidation(t *testing.T) {
	h := NewHandler(nil, testAccess)
	for _, headers := range [][]string{nil, {"Basic writer"}, {"Bearer  writer"}, {"Bearer writer,other"}, {"Bearer writer", "Bearer other"}, {"Bearer unknown"}} {
		r := postPolicy(httpPolicy)
		r.Header["Authorization"] = headers
		w := executeHTTP(h, r)
		require.Equal(t, 401, w.Code)
		require.Equal(t, "Bearer", w.Header().Get("WWW-Authenticate"))
	}
	require.Equal(t, 401, executeHTTP(NewHandler(nil, nil), postPolicy(httpPolicy)).Code)
	for _, tc := range []struct {
		r      *http.Request
		header string
		values []string
		want   int
	}{
		{postPolicy(httpPolicy), "Authorization", []string{"Bearer reader"}, 403},
		{postPolicy(httpPolicy), "Idempotency-Key", nil, 400},
		{postPolicy(httpPolicy), "Idempotency-Key", []string{"one", "two"}, 400},
		{postPolicy(httpPolicy), "Content-Type", []string{"text/plain"}, 415},
		{postPolicy(strings.Repeat(" ", MaxRequestBytes+1)), "", nil, 413},
		{postPolicy(strings.Replace(httpPolicy, "v1", "v2", 1)), "", nil, 400},
		{postPolicy(httpPolicy + "{}"), "", nil, 400},
		{httptest.NewRequest("GET", Path, nil), "", nil, 405},
		{httptest.NewRequest("DELETE", Path+"/job", nil), "", nil, 405},
		{httptest.NewRequest("GET", Path+"/job/events/x", nil), "", nil, 404},
		{httptest.NewRequest("GET", Path+"/job/events", nil), "Last-Event-Id", []string{"-1"}, 400},
	} {
		tc.r.Header.Set("Authorization", "Bearer writer")
		if tc.header != "" {
			tc.r.Header[tc.header] = tc.values
		}
		w := executeHTTP(h, tc.r)
		require.Equal(t, tc.want, w.Code, "%s %s %v", tc.r.Method, tc.r.URL, tc.values)
		require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
		require.NotContains(t, w.Body.String(), "192.0.2.0")
	}
}

func TestHTTPJobAndResume(t *testing.T) {
	h := NewHandler(transportService(t), testAccess)
	w := executeHTTP(h, postPolicy(httpPolicy))
	require.Equal(t, 202, w.Code)
	var job Job
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &job))
	location := w.Header().Get("Location")
	require.Equal(t, Path+"/"+job.ID, location)
	require.Equal(t, location, executeHTTP(h, postPolicy(httpPolicy)).Header().Get("Location"))
	changed := postPolicy(strings.Replace(httpPolicy, "tunnel", "block", 1))
	require.Equal(t, 409, executeHTTP(h, changed).Code)
	r := httptest.NewRequest("GET", location+"/events", nil)
	r.Header.Set("Authorization", "Bearer reader")
	r.Header.Set("Last-Event-ID", "1")
	progress := executeHTTP(h, r)
	require.True(t, progress.Flushed)
	require.Equal(t, "text/event-stream", progress.Header().Get("Content-Type"))
	require.NotContains(t, progress.Body.String(), "id: 1\n")
	require.Contains(t, progress.Body.String(), "id: 2\nevent: "+EventName+"\ndata: ")
	require.Contains(t, progress.Body.String(), "id: 3\nevent: "+EventName+"\ndata: ")
	r.Header.Set("Last-Event-ID", "3")
	require.Equal(t, 204, executeHTTP(h, r).Code)
	r = httptest.NewRequest("GET", location, nil)
	r.Header.Set("Authorization", "Bearer reader")
	current := executeHTTP(h, r)
	require.Equal(t, 200, current.Code)
	require.NoError(t, json.Unmarshal(current.Body.Bytes(), &job))
	require.Equal(t, "succeeded", job.Status)
	require.NotNil(t, job.Plan)
}

func TestHTTPServiceErrors(t *testing.T) {
	for err, want := range map[error]int{
		ErrInvalid: 400, ErrNotFound: 404, ErrConflict: 409, ErrBusy: 429, ErrUnavailable: 503,
		context.Canceled: 408, context.DeadlineExceeded: 504, fmt.Errorf("secret"): 500,
	} {
		w := httptest.NewRecorder()
		rejectService(w, fmt.Errorf("secret: %w", err))
		require.Equal(t, want, w.Code)
		require.NotContains(t, w.Body.String(), "secret")
		var p problem
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &p))
		require.NotEmpty(t, p.Code)
		require.False(t, p.Degraded)
		require.Equal(t, want == 429 || want >= 500, p.Retryable)
		require.NotEmpty(t, p.CorrelationID)
		require.Equal(t, p.CorrelationID, w.Header().Get("X-Correlation-ID"))
	}
}

func FuzzHTTPTenantIsolation(f *testing.F) {
	h := NewHandler(transportService(f), testAccess)
	posted := executeHTTP(h, postPolicy(httpPolicy))
	require.Equal(f, 202, posted.Code)
	path := posted.Header().Get("Location")
	f.Add("alpha")
	f.Add("other")
	f.Add("alpha\x00beta")
	f.Fuzz(func(t *testing.T, claimedTenant string) {
		for _, suffix := range []string{"", "/events"} {
			r := httptest.NewRequest("GET", path+suffix+"?tenant=alpha", nil)
			r.Header.Set("Authorization", "Bearer other")
			r.Header.Set("X-Tenant-ID", claimedTenant)
			w := executeHTTP(h, r)
			require.Equal(t, 404, w.Code)
			require.NotContains(t, w.Body.String(), "plan_digest")
		}
	})
}
