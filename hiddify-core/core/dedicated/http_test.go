package dedicated

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var (
	writer = strings.Repeat("a", 64)
	reader = strings.Repeat("b", 64)
	other  = strings.Repeat("c", 64)
)

func accounts() []account {
	return []account{
		{Tenant: "red", Writer: digest([]byte(writer)), Reader: digest([]byte(reader))},
		{Tenant: "blue", Writer: digest([]byte(other))},
	}
}

func setupDir(t testing.TB, grants []account) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "access.json"), encode(grants), 0600))
	return dir
}

func openTest(t testing.TB, dir, socket string) *Service {
	t.Helper()
	s, err := Open(dir, socket)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	return s
}

func call(h http.Handler, method, path, token, body string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i < len(headers); i += 2 {
		r.Header.Add(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func post(s *Service, token, key, body string) *httptest.ResponseRecorder {
	return call(s, "POST", Path, token, body, "Idempotency-Key", key, "Content-Type", "application/json; charset=utf-8")
}

func TestHTTPContract(t *testing.T) {
	s := openTest(t, setupDir(t, accounts()), "")
	schema := call(s, "GET", Path+"/schema", reader, "")
	require.Equal(t, 200, schema.Code)
	require.JSONEq(t, string(encode(reportSchema())), schema.Body.String())
	body := string(encode(report("DEGRADED")))
	first := post(s, writer, "first", body)
	require.Equal(t, 202, first.Code)
	require.Equal(t, "no-store", first.Header().Get("Cache-Control"))
	var queued Event
	require.NoError(t, json.Unmarshal(first.Body.Bytes(), &queued))
	require.Equal(t, "queued", queued.Status)
	location := first.Header().Get("Location")
	require.Equal(t, Path+"/"+queued.ID, location)
	require.Equal(t, 404, call(s, "GET", location, other, "").Code)
	require.Equal(t, 404, call(s, "GET", location+"/events", other, "").Code)
	blue := post(s, other, "first", body)
	require.Equal(t, 202, blue.Code)
	require.NotEqual(t, location, blue.Header().Get("Location"))
	stream := call(s, "GET", location+"/events", reader, "")
	require.Equal(t, "text/event-stream", stream.Header().Get("Content-Type"))
	frames := strings.Split(strings.TrimSpace(stream.Body.String()), "\n\n")
	require.Len(t, frames, 3)
	previous := ""
	for i, frame := range frames {
		prefix := fmt.Sprintf("id: %d\nevent: %s\ndata: ", i+1, EventName)
		require.True(t, strings.HasPrefix(frame, prefix))
		var event Event
		require.NoError(t, json.Unmarshal([]byte(strings.TrimPrefix(frame, prefix)), &event))
		require.Equal(t, queued.ID, event.ID)
		require.Equal(t, i+1, event.Sequence)
		require.Equal(t, stages[i], event.Status)
		require.Equal(t, previous, event.Previous)
		previous = event.AuditChecksum
		event.AuditChecksum = ""
		require.Equal(t, digest(encode(event)), previous)
	}
	resumed := call(s, "GET", location+"/events", reader, "", "Last-Event-ID", "2")
	require.Equal(t, frames[2], strings.TrimSpace(resumed.Body.String()))
	require.Equal(t, 204, call(s, "GET", location+"/events", reader, "", "Last-Event-ID", "3").Code)
	require.Equal(t, 400, call(s, "GET", location+"/events", reader, "", "Last-Event-ID", "-1").Code)
	get := call(s, "GET", location, reader, "")
	require.Equal(t, 200, get.Code)
	var complete Event
	require.NoError(t, json.Unmarshal(get.Body.Bytes(), &complete))
	require.Equal(t, previous, complete.AuditChecksum)
	require.Equal(t, "completed", complete.Status)
	require.True(t, complete.DegradedFallback)
	require.Equal(t, "pool_degraded", complete.Result.FallbackReason)
	replay := post(s, writer, "first", "  "+body)
	require.Equal(t, 200, replay.Code)
	require.JSONEq(t, get.Body.String(), replay.Body.String())
	require.Equal(t, 409, post(s, writer, "first", string(encode(report("READY")))).Code)
}

func TestStreamDeliversProgressBeforeInferenceReturns(t *testing.T) {
	release := make(chan struct{})
	_, source := summarize(report("READY"))
	socket := localReceiver(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
			w.Write(modelReply(source))
		case <-r.Context().Done():
		}
	})
	s := openTest(t, setupDir(t, accounts()), socket)
	server := httptest.NewServer(s)
	defer server.Close()
	location := post(s, writer, "first", string(encode(report("READY")))).Header().Get("Location")
	require.Equal(t, 409, call(s, "GET", location+"/events", reader, "", "Last-Event-ID", "3").Code)
	req, err := http.NewRequestWithContext(t.Context(), "GET", server.URL+location+"/events", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+reader)
	resp, err := server.Client().Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	scan := bufio.NewScanner(resp.Body)
	var statuses []string
	for scan.Scan() {
		if data, ok := strings.CutPrefix(scan.Text(), "data: "); ok {
			var event Event
			require.NoError(t, json.Unmarshal([]byte(data), &event))
			statuses = append(statuses, event.Status)
			if event.Status == "analyzing" {
				close(release)
			}
			if event.Status == "completed" {
				require.Equal(t, "r38", event.Result.Method)
			}
		}
	}
	require.NoError(t, scan.Err())
	require.Equal(t, stages[:], statuses)
}

func TestHTTPRejections(t *testing.T) {
	s := openTest(t, setupDir(t, accounts()), "")
	body := string(encode(report("READY")))
	for _, tc := range []struct {
		code                int
		method, path, token string
		headers             []string
	}{
		{401, "GET", Path, "", nil},
		{401, "GET", Path, reader, []string{"Authorization", "Bearer " + writer}},
		{403, "POST", Path, reader, nil},
		{400, "POST", Path, writer, nil},
		{400, "POST", Path, writer, []string{"Idempotency-Key", "bad key"}},
		{400, "POST", Path, writer, []string{"Idempotency-Key", "k", "Idempotency-Key", "k2"}},
		{415, "POST", Path, writer, []string{"Idempotency-Key", "k", "Content-Type", "text/plain"}},
		{400, "GET", Path + "?tenant=red", reader, nil},
		{404, "GET", Path + "/other", reader, nil},
		{405, "GET", Path, reader, nil},
		{405, "PUT", Path + "/schema", reader, nil},
	} {
		w := call(s, tc.method, tc.path, tc.token, body, tc.headers...)
		require.Equal(t, tc.code, w.Code, tc)
		require.NotEmpty(t, w.Header().Get("X-Correlation-ID"))
	}
	for _, bad := range []string{
		body + body, strings.Replace(body, "v1", "v2", 1), strings.Replace(body, "region", "Region", 1),
		`{"version":"internal.core.v1",` + body[1:],
		`{"tenant_id":"red",` + body[1:],
		`{"callback_url":"http://example.invalid",` + body[1:],
		`{"ip":"private",` + body[1:],
	} {
		require.Equal(t, 400, post(s, writer, "first", bad).Code, bad)
	}
	require.Equal(t, 413, post(s, writer, "first", strings.Repeat("x", 4097)).Code)
}

func FuzzTenantIsolation(f *testing.F) {
	s := openTest(f, setupDir(f, accounts()), "")
	location := post(s, writer, "same", string(encode(report("READY")))).Header().Get("Location")
	s.wg.Wait()
	f.Add("red")
	f.Add("../red")
	f.Add(writer)
	f.Add("red\x00blue")
	f.Fuzz(func(t *testing.T, override string) {
		for _, tail := range []string{"", "/events"} {
			w := call(s, "GET", location+tail, other, "", "X-Tenant-ID", override, "X-User", override)
			require.Equal(t, 404, w.Code)
			require.NotContains(t, w.Body.String(), "source_sha256")
		}
		w := call(s, "GET", location, other, "", "Authorization", "Bearer "+override)
		require.Equal(t, 401, w.Code)
		bad := `{"tenant":` + string(encode(override)) + "," + string(encode(report("READY")))[1:]
		code := post(s, other, "same", bad).Code
		require.Contains(t, []int{400, 413}, code)
	})
}
