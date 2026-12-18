package automated

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/require"
)

func testAuth(token string) (string, string, bool) {
	switch token {
	case "writer":
		return "red", "reporter", true
	case "viewer":
		return "red", "", true
	case "blue":
		return "blue", "reporter", true
	}
	return "", "", false
}

const validBody = `{"version":"internal.core.v1","group":"north","clock":1,"state":"STARTED"}`

func request(h http.Handler, method, path, token, body string, headers ...string) *httptest.ResponseRecorder {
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

func TestContractAndIsolation(t *testing.T) {
	require.Equal(t, "/api/v2/vipro_vpn/automated-censorship-dpi-evasion", Path)
	require.Equal(t, "com.aether.r28.automated_censorship_dpi_evasion.v1", EventName)
	s := openTest(t, t.TempDir())
	h := NewHandler(s, testAuth)
	post := func(token, body string) *httptest.ResponseRecorder {
		return request(h, "POST", Path, token, body, "Content-Type", "application/json; charset=UTF-8", "Idempotency-Key", "item", "X-Tenant-ID", "blue")
	}
	first := post("writer", validBody)
	require.Equal(t, 200, first.Code)
	require.Equal(t, "no-store", first.Header().Get("Cache-Control"))
	var receipt Receipt
	require.NoError(t, json.Unmarshal(first.Body.Bytes(), &receipt))
	require.Equal(t, "applied", receipt.Status)
	require.Len(t, receipt.AuditChecksum, 64)
	require.JSONEq(t, first.Body.String(), post("writer", validBody).Body.String())
	other := strings.Replace(validBody, "STARTED", "STOPPED", 1)
	require.Equal(t, 409, post("writer", other).Code)
	require.Equal(t, 403, post("viewer", other).Code)
	require.Equal(t, 200, post("blue", other).Code)
	for token, state := range map[string]string{"viewer": "STARTED", "blue": "STOPPED"} {
		get := request(h, "GET", Path, token, "", "X-Tenant-ID", "blue")
		require.Equal(t, 200, get.Code)
		var snap Snapshot
		require.NoError(t, json.Unmarshal(get.Body.Bytes(), &snap))
		require.Len(t, snap.Groups, 1)
		require.Equal(t, state, snap.Groups[0].State)
		require.Equal(t, "reporter", snap.Groups[0].Source)
		if token == "viewer" {
			require.Equal(t, receipt.Head, snap.Head)
		}
	}
	for _, body := range []string{
		validBody + validBody,
		strings.Replace(validBody, "clock", "Clock", 1),
		strings.Replace(validBody, "v1", "v2", 1),
		strings.Replace(validBody, "north", localCore, 1),
		strings.Replace(validBody, "1,", "-1,", 1),
		`{"tenant_id":"blue",` + validBody[1:],
		`{"source":"other",` + validBody[1:],
		`{"clock":3,` + validBody[1:],
		`{"available":true,` + validBody[1:],
	} {
		require.Equal(t, 400, post("writer", body).Code, body)
	}
	require.Equal(t, 413, post("writer", strings.Repeat(" ", maxBody+1)).Code)
	for _, tc := range []struct {
		code                int
		method, path, token string
		headers             []string
	}{
		{404, "GET", "/other", "writer", nil},
		{401, "GET", Path, "", nil},
		{401, "GET", Path, "writer", []string{"Authorization", "Bearer blue"}},
		{401, "GET", Path + "/events", "invalid", nil},
		{400, "GET", Path + "?tenant=blue", "writer", nil},
		{400, "POST", Path, "writer", nil},
		{400, "POST", Path, "writer", []string{"Idempotency-Key", "a", "Idempotency-Key", "b"}},
		{415, "POST", Path, "writer", []string{"Idempotency-Key", "ok", "Content-Type", "text/plain"}},
		{405, "PUT", Path, "writer", nil},
		{405, "POST", Path + "/events", "writer", nil},
		{403, "GET", Path + "/events", "writer", []string{"Origin", "https://example.org"}},
		{400, "GET", Path + "/events?after=1&after=0", "viewer", nil},
		{400, "GET", Path + "/events?after=-1", "viewer", nil},
		{409, "GET", Path + "/events?after=2", "viewer", nil},
	} {
		got := request(h, tc.method, tc.path, tc.token, validBody, tc.headers...)
		require.Equal(t, tc.code, got.Code, tc)
		require.NotEmpty(t, got.Header().Get("X-Correlation-ID"))
	}
	require.NoError(t, s.Close())
	got := request(h, "GET", Path, "viewer", "")
	require.Equal(t, 503, got.Code)
	require.JSONEq(t, fmt.Sprintf(`{"code":"OWN28_PROVIDER_UNAVAILABLE","retryable":true,"degraded_fallback_used":false,"correlation_id":%q}`, got.Header().Get("X-Correlation-ID")), got.Body.String())
}

func TestSessionLimitIsPerTenant(t *testing.T) {
	s := openTest(t, t.TempDir())
	for range maxSessions {
		_, err := s.subscribe("red", 0, make(chan struct{}, 1))
		require.NoError(t, err)
	}
	w := request(NewHandler(s, testAuth), "GET", Path+"/events", "viewer", "")
	require.Equal(t, 429, w.Code)
	require.NotEmpty(t, w.Header().Get("Retry-After"))
	_, err := s.subscribe("blue", 0, make(chan struct{}, 1))
	require.NoError(t, err)
	// A full notification buffer cannot block a later write.
	require.NoError(t, s.ObserveCore("red", "STARTED"))
	require.NoError(t, s.ObserveCore("red", "STOPPED"))
}

func dial(t testing.TB, server, token, query string) *websocket.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server, "http")+Path+"/events"+query, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + token}},
	})
	require.NoError(t, err)
	t.Cleanup(func() { c.CloseNow() })
	return c
}

func readFrame(t testing.TB, c *websocket.Conn) frame {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	kind, data, err := c.Read(ctx)
	require.NoError(t, err)
	require.Equal(t, websocket.MessageBinary, kind)
	var f frame
	require.NoError(t, json.Unmarshal(data, &f))
	require.Equal(t, EventName, f.Event)
	require.Equal(t, Version, f.Version)
	require.NotEqual(t, f.Snapshot == nil, f.Delta == nil)
	return f
}

func TestStreamReplayAndCompactedCursor(t *testing.T) {
	s := openTest(t, t.TempDir())
	server := httptest.NewServer(NewHandler(s, testAuth))
	defer server.Close()
	conn := dial(t, server.URL, "viewer", "")
	before := readFrame(t, conn).Snapshot
	require.Equal(t, initial("red"), *before)
	require.NoError(t, s.ObserveCore("blue", "STOPPED"))
	require.NoError(t, s.ObserveCore("red", "STARTED"))
	first := readFrame(t, conn).Delta
	require.Equal(t, before.AuditChecksum, first.Previous)
	require.Equal(t, "STARTED", first.Entry.State)
	require.NoError(t, conn.CloseNow())
	for i := 2; i <= maxTail; i++ {
		_, err := s.Apply(t.Context(), "red", "reporter", fmt.Sprint(i), update(uint64(i), "WAITING"))
		require.NoError(t, err)
	}
	start := time.Now()
	resumed := dial(t, server.URL, "viewer", "?after=1")
	last := first.Head
	for i := 2; i <= maxTail; i++ {
		change := readFrame(t, resumed).Delta
		require.Equal(t, uint64(i), change.Revision)
		require.Equal(t, last.AuditChecksum, change.Previous)
		require.Equal(t, checksum(change.Previous, change.Revision, change.Entry, change.StateDigest), change.AuditChecksum)
		last = change.Head
	}
	t.Logf("reconnect and replay %d deltas: %v", maxTail-1, time.Since(start))
	require.Equal(t, snapshot(t, s, "red").Head, last)
	require.NoError(t, s.ObserveCore("red", "NO_AVAILABLE_PROXIES"))
	change := readFrame(t, resumed).Delta
	require.True(t, change.Entry.DegradedFallbackUsed)
	require.Equal(t, last.AuditChecksum, change.Previous)
	compacted := dial(t, server.URL, "viewer", "?after=1")
	require.Equal(t, snapshot(t, s, "red"), *readFrame(t, compacted).Snapshot)
	require.NoError(t, s.Close())
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	_, _, err := compacted.Read(ctx)
	require.Error(t, err)
	require.NoError(t, ctx.Err())
}

func FuzzTenantIsolation(f *testing.F) {
	s := openTest(f, f.TempDir())
	require.NoError(f, s.ObserveCore("red", "STARTED"))
	h := NewHandler(s, testAuth)
	f.Add("red")
	f.Add("../red")
	f.Add("red\x00blue")
	f.Add("writer")
	f.Add("blue, Bearer writer")
	f.Add(strings.Repeat("x", maxBody))
	f.Fuzz(func(t *testing.T, override string) {
		// Both a second bearer credential and an identity in the payload
		// must fail before any lookup or commit on behalf of that identity.
		w := request(h, "GET", Path, "blue", "", "Authorization", "Bearer "+override)
		require.Equal(t, 401, w.Code)
		name, err := json.Marshal(override)
		require.NoError(t, err)
		body := `{"tenant_id":` + string(name) + "," + validBody[1:]
		w = request(h, "POST", Path, "blue", body, "Content-Type", "application/json", "Idempotency-Key", "fuzz")
		if len(body) > maxBody {
			require.Equal(t, 413, w.Code)
		} else {
			require.Equal(t, 400, w.Code)
		}
		w = request(h, "GET", Path, "blue", "", "X-Tenant-ID", override, "X-User-ID", override)
		require.Equal(t, 200, w.Code)
		var snap Snapshot
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &snap))
		require.Equal(t, initial("blue"), snap)
		w = request(h, "GET", Path+"/events?after=1", "blue", "", "X-Tenant-ID", override)
		require.Equal(t, 409, w.Code)
		require.Equal(t, uint64(1), snapshot(t, s, "red").Revision)
	})
}

func BenchmarkPropagation50(b *testing.B) {
	s := openTest(b, b.TempDir())
	server := httptest.NewServer(NewHandler(s, testAuth))
	defer server.Close()
	var clients [50]*websocket.Conn
	for i := range clients {
		clients[i] = dial(b, server.URL, "viewer", "")
		require.NotNil(b, readFrame(b, clients[i]).Snapshot)
	}
	samples := make([]time.Duration, 0, b.N)
	acks := make([]time.Duration, 0, b.N)
	delivery := make([]time.Duration, 0, b.N)
	b.ResetTimer()
	for i := range b.N {
		body := fmt.Sprintf(`{"version":"internal.core.v1","group":"north","clock":%d,"state":"%s"}`, i+1, []string{"STARTED", "WAITING"}[i%2])
		req, err := http.NewRequestWithContext(b.Context(), "POST", server.URL+Path, strings.NewReader(body))
		require.NoError(b, err)
		req.Header.Set("Authorization", "Bearer writer")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", fmt.Sprint(i))
		start := time.Now()
		resp, err := server.Client().Do(req)
		require.NoError(b, err)
		// Read through EOF so the writer can reuse its connection. The
		// persisted receipt and every subscriber must agree on the same head.
		data, err := io.ReadAll(resp.Body)
		require.NoError(b, resp.Body.Close())
		require.NoError(b, err)
		require.Equal(b, 200, resp.StatusCode)
		var receipt Receipt
		require.NoError(b, json.Unmarshal(data, &receipt))
		require.Equal(b, "applied", receipt.Status)
		require.Equal(b, uint64(i+1), receipt.Revision)
		require.Len(b, receipt.AuditChecksum, 64)
		ack := time.Since(start)
		for _, c := range clients {
			delta := readFrame(b, c).Delta
			require.NotNil(b, delta)
			require.Equal(b, uint64(i+1), delta.Revision)
			require.Equal(b, receipt.Head, delta.Head)
		}
		total := time.Since(start)
		samples = append(samples, total)
		acks = append(acks, ack)
		delivery = append(delivery, total-ack)
	}
	b.StopTimer()
	// Retain the original cold 20 sequential updates as a separate gate.
	report := func(values []time.Duration, unit string) {
		slices.Sort(values)
		b.ReportMetric(float64(values[(95*len(values)-1)/100])/float64(time.Millisecond), unit)
	}
	if len(samples) >= 20 {
		report(slices.Clone(samples[:20]), "ms/first20-p95")
	}
	report(acks, "ms/ack-p95")
	report(delivery, "ms/remaining-p95")
	report(samples, "ms/p95")
	b.ReportMetric(float64(samples[len(samples)-1])/float64(time.Millisecond), "ms/max")
}
