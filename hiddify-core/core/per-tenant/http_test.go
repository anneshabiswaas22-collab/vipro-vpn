package meter

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func request(s *Service, method, path, role, body string, headers ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if role != "" {
		req.Header.Set("Authorization", bearer(role))
	}
	for i := 0; i < len(headers); i += 2 {
		req.Header.Add(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	return w
}

func post(s *Service, role, key, body string) *httptest.ResponseRecorder {
	return request(s, "POST", Path, role, body, "Idempotency-Key", key, "Content-Type", "application/json; charset=UTF-8")
}

func postPolicy(s *Service, role, key string, p signedPolicy) *httptest.ResponseRecorder {
	return request(s, "POST", Path+"/policy", role, string(p.Body), "Idempotency-Key", key, "Content-Type", "application/json",
		"X-Policy-SHA256", p.SHA256, "X-Policy-Signature", p.Signature)
}

func TestRESTContract(t *testing.T) {
	require.Equal(t, "/api/v2/vipro_vpn/per-tenant-bandwidth-abuse-metering", Path)
	require.Equal(t, "com.aether.r28.per_tenant_bandwidth_abuse_metering.v1", EventName)
	dir, key := setup(t)
	s := openTest(t, dir)
	signed := sign(key, policy())
	require.Equal(t, 403, postPolicy(s, "red-reporter", "p", signed).Code)
	require.Equal(t, 400, postPolicy(s, "blue-admin", "p", signed).Code)
	invalid := signed
	invalid.SHA256 = strings.Repeat("a", 64)
	require.Equal(t, 403, postPolicy(s, "red-admin", "p", invalid).Code)
	first := postPolicy(s, "red-admin", "p", signed)
	require.Equal(t, 201, first.Code)
	require.NotContains(t, first.Body.String(), signed.Signature)
	require.NotContains(t, first.Body.String(), token("red-admin"))
	u := sample()
	body := string(encode(u))
	for _, role := range []string{"red-admin", "red-reader"} {
		require.Equal(t, 403, post(s, role, "x", body).Code)
	}
	created := post(s, "red-reporter", "x", body)
	require.Equal(t, 201, created.Code)
	require.Equal(t, "no-store", created.Header().Get("Cache-Control"))
	var event Event
	require.NoError(t, json.Unmarshal(created.Body.Bytes(), &event))
	require.True(t, event.Decision.Allowed)
	require.Equal(t, "usage_recorded", event.Status)
	require.Equal(t, Path+"/receipts/"+event.ID, created.Header().Get("Location"))
	replay := post(s, "red-reporter", "x", " "+body)
	require.Equal(t, 200, replay.Code)
	require.JSONEq(t, created.Body.String(), replay.Body.String())
	require.JSONEq(t, created.Body.String(), request(s, "GET", created.Header().Get("Location"), "red-reader", "").Body.String())
	require.Equal(t, 404, request(s, "GET", created.Header().Get("Location"), "blue-reader", "").Code)
	require.Equal(t, 403, request(s, "GET", Path+"/audit", "red-reader", "").Code)
	audit := request(s, "GET", Path+"/audit", "red-admin", "")
	require.Equal(t, 200, audit.Code)
	require.Contains(t, audit.Body.String(), event.Checksum)
	status := request(s, "GET", Path, "red-reader", "")
	require.Contains(t, status.Body.String(), `"version":"internal.core.v1"`)
	require.Contains(t, status.Body.String(), `"allowed":true`)
	require.Contains(t, status.Body.String(), event.Checksum)
	u.Download++
	require.Equal(t, 409, post(s, "red-reporter", "x", string(encode(u))).Code)
	require.NoError(t, s.Close())
	failed := request(s, "GET", Path, "red-reader", "")
	require.Equal(t, 503, failed.Code)
	require.Contains(t, failed.Body.String(), `"allowed":false`)
	require.Equal(t, "1", failed.Header().Get("Retry-After"))
}

func TestInvalidRequests(t *testing.T) {
	dir, _ := setup(t)
	s := openTest(t, dir)
	body := string(encode(sample()))
	for _, tc := range []struct {
		code               int
		method, path, role string
		headers            []string
	}{
		{401, "GET", Path, "", nil}, {401, "GET", Path, "bad", nil},
		{401, "GET", Path, "red-reader", []string{"Authorization", bearer("red-admin")}},
		{400, "GET", Path + "?tenant=blue", "red-reader", nil},
		{405, "DELETE", Path, "red-admin", nil},
		{404, "GET", Path + "/missing", "red-admin", nil},
		{400, "POST", Path, "red-reporter", nil},
		{400, "POST", Path, "red-reporter", []string{"Idempotency-Key", "bad key"}},
		{400, "POST", Path, "red-reporter", []string{"Idempotency-Key", "x", "Idempotency-Key", "y"}},
		{415, "POST", Path, "red-reporter", []string{"Idempotency-Key", "x", "Content-Type", "text/plain"}},
		{400, "GET", Path + "/events", "red-reader", []string{"Last-Event-ID", "-1"}},
		{409, "GET", Path + "/events", "red-reader", []string{"Last-Event-ID", "1"}},
	} {
		w := request(s, tc.method, tc.path, tc.role, body, tc.headers...)
		require.Equal(t, tc.code, w.Code, tc)
		require.NotEmpty(t, w.Header().Get("X-Correlation-ID"))
	}
	for _, bad := range []string{
		body + body, strings.Replace(body, "v1", "v2", 1), strings.Replace(body, "READY", "UNKNOWN", 1),
		strings.Replace(body, `"session":1`, `"session":0`, 1),
		strings.Replace(body, `"abuse_total":1,`, "", 1),
		strings.Replace(body, `"abuse_total":1`, `"abuse_total":null`, 1),
		`{"tenant":"blue",` + body[1:], `{"session":2,` + body[1:],
	} {
		require.Equal(t, 400, post(s, "red-reporter", "x", bad).Code, bad)
	}
	require.Equal(t, 413, post(s, "red-reporter", "x", strings.Repeat("a", maxBody+1)).Code)
}

func TestLiveAndResumedProgress(t *testing.T) {
	dir, key := setup(t)
	s := openTest(t, dir)
	server := httptest.NewServer(s)
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	subscribe := func(after string) *bufio.Scanner {
		req, err := http.NewRequestWithContext(ctx, "GET", server.URL+Path+"/events", nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", bearer("red-reader"))
		if after != "" {
			req.Header.Set("Last-Event-ID", after)
		}
		resp, err := server.Client().Do(req)
		require.NoError(t, err)
		t.Cleanup(func() { resp.Body.Close() })
		require.Equal(t, "text/event-stream", resp.Header.Get("Content-Type"))
		return bufio.NewScanner(resp.Body)
	}
	read := func(scan *bufio.Scanner) Event {
		t.Helper()
		for scan.Scan() {
			if body, ok := strings.CutPrefix(scan.Text(), "data: "); ok {
				var e Event
				require.NoError(t, json.Unmarshal([]byte(body), &e))
				require.Equal(t, EventName, e.Event)
				return e
			}
		}
		t.Fatalf("stream ended: %v", scan.Err())
		return Event{}
	}
	live := subscribe("")
	u := sample()
	require.Equal(t, 201, post(s, "blue-reporter", "x", string(encode(u))).Code)
	first := install(t, s.ledgers[0], key)
	require.Equal(t, first, read(live))
	start := time.Now()
	u.Pool = "DEGRADED"
	require.Equal(t, 201, post(s, "red-reporter", "x", string(encode(u))).Code)
	event := read(live)
	elapsed := time.Since(start)
	require.Equal(t, first.Checksum, event.Previous)
	require.False(t, event.Decision.Allowed)
	require.True(t, event.Decision.Degraded)
	require.Equal(t, event, read(subscribe("1")))
	t.Logf("degraded submission through streamed denial: %v", elapsed)
	require.Less(t, elapsed, 500*time.Millisecond)
}

func FuzzReceiptIsolation(f *testing.F) {
	dir, key := setup(f)
	s := openTest(f, dir)
	first := install(f, s.ledgers[0], key)
	f.Add("red")
	f.Add("../red")
	f.Add(bearer("red-admin"))
	f.Add("red\x00blue")
	f.Fuzz(func(t *testing.T, override string) {
		w := request(s, "GET", Path+"/receipts/"+first.ID, "blue-reader", "", "X-Tenant-ID", override, "X-User", override)
		require.Equal(t, 404, w.Code)
		require.NotContains(t, w.Body.String(), first.Checksum)
		w = request(s, "GET", Path, "blue-reader", "", "Authorization", override)
		require.Equal(t, 401, w.Code)
		bad := `{"tenant_id":` + string(encode(override)) + "," + string(encode(sample()))[1:]
		require.Contains(t, []int{400, 413}, post(s, "blue-reporter", "key", bad).Code)
	})
}
