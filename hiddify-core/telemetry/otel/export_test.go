package otel

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	collector "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	trace "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"
)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func reply(code int, data []byte) (*http.Response, error) {
	return &http.Response{StatusCode: code, Body: io.NopCloser(bytes.NewReader(data)), Header: http.Header{}}, nil
}

func TestOWN14Export(t *testing.T) {
	got := make(chan []byte, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/i/v1/traces" || r.Method != "POST" || r.Header.Get("Authorization") != "Bearer project-token" || r.Header.Get("Content-Type") != "application/x-protobuf" {
			t.Error("invalid owner request")
		}
		payload, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		got <- payload
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(200)
	}))
	defer server.Close()
	h := fixture(t)
	h.config.Endpoint = server.URL + "/i/v1/traces"
	h.config.PricePerThousand = 2000
	h.config.CostThreshold = 160
	h.client = server.Client()
	submit(t, h, valid, 202)
	submit(t, h, strings.NewReplacer("core.start", "core.traffic", "duration_us", "bytes").Replace(valid), 202)
	submit(t, h, strings.Replace(valid, "ok", "error", 1), 202)
	h.RecordAI(false, 1200000, 80)
	h.flush(t.Context())
	require.Zero(t, depth(t, h, outbox))
	body := <-got
	for _, secret := range []string{"project-token", "acme", "tenant_id", server.URL, "Authorization"} {
		require.NotContains(t, string(body), secret)
	}
	var req collector.ExportTraceServiceRequest
	require.NoError(t, proto.Unmarshal(body, &req))
	resource := req.GetResourceSpans()[0]
	require.Len(t, resource.Resource.Attributes, 1)
	require.Equal(t, "vipro-vpn", resource.Resource.Attributes[0].Value.GetStringValue())
	scope := resource.ScopeSpans[0]
	require.Equal(t, "contracts.telemetry.otel.v1", scope.Scope.Name)
	require.Len(t, scope.Spans, 4)
	for i, s := range scope.Spans {
		require.Equal(t, "com.aether.r28.r07_telemetry_error_usage_metering_hook.v1", s.Name)
		require.Len(t, s.TraceId, 16)
		require.Len(t, s.SpanId, 8)
		attrs := s.Attributes
		if i < 2 {
			require.True(t, s.GetStatus().GetCode() == trace.Status_STATUS_CODE_ERROR || attrs[2].Value.GetBoolValue())
		}
		switch attrs[0].Value.GetStringValue() {
		case "ai.import_tip":
			require.EqualValues(t, 1200000000, s.EndTimeUnixNano-s.StartTimeUnixNano)
			require.EqualValues(t, 80, attrs[3].Value.GetIntValue())
			require.EqualValues(t, 160, attrs[4].Value.GetIntValue())
			require.True(t, attrs[5].Value.GetBoolValue())
		case "core.traffic":
			require.EqualValues(t, 42, attrs[3].Value.GetIntValue())
		case "core.start":
			require.EqualValues(t, 42000, s.EndTimeUnixNano-s.StartTimeUnixNano)
			require.Equal(t, attrs[1].Value.GetStringValue() == "error", s.GetStatus().GetCode() == trace.Status_STATUS_CODE_ERROR)
		default:
			t.Fatal("unexpected operation")
		}
	}
}

func TestOutageRetryCircuitAndReplay(t *testing.T) {
	h := fixture(t)
	now := h.now()
	h.now = func() time.Time { return now }
	calls, probes, waits := 0, 0, 0
	healthy := false
	var key string
	h.wait = func(ctx context.Context, attempt int) error {
		require.Equal(t, waits%3, attempt)
		waits++
		return nil
	}
	h.client.Transport = transport(func(r *http.Request) (*http.Response, error) {
		_, ok := r.Context().Deadline()
		require.True(t, ok)
		if r.Method == "GET" {
			probes++
			require.Equal(t, "/healthz", r.URL.Path)
			require.Empty(t, r.Header.Get("Authorization"))
			if !healthy {
				return reply(503, nil)
			}
			return reply(200, nil)
		}
		calls++
		if healthy {
			return reply(200, nil)
		}
		if calls == 1 {
			key = r.Header.Get("Idempotency-Key")
		}
		require.NotEmpty(t, key)
		require.Equal(t, key, r.Header.Get("Idempotency-Key"))
		if calls%2 == 0 {
			return reply(503, nil)
		}
		return reply(429, nil)
	})
	submit(t, h, valid, 202)
	for i := 0; i < 6; i++ {
		h.flush(t.Context())
	}
	require.Equal(t, 20, calls)
	require.Equal(t, 15, waits)
	require.Zero(t, probes)
	d := submit(t, h, valid, 202)
	require.Equal(t, unavailable, d.Code)
	require.True(t, d.Degraded && d.Sampled && !d.Retryable)
	require.EqualValues(t, 2, depth(t, h, outbox))
	now = now.Add(15 * time.Second)
	h.flush(t.Context())
	require.Equal(t, 1, probes)
	healthy = true
	h.flush(t.Context())
	require.Equal(t, 20, calls)
	now = now.Add(15 * time.Second)
	h.flush(t.Context())
	require.Equal(t, 2, probes)
	require.Equal(t, 21, calls)
	require.False(t, h.offline.Load())
	require.Zero(t, depth(t, h, outbox))
}

func TestBadAcknowledgementKeptOnDisk(t *testing.T) {
	h := fixture(t)
	partial, err := proto.Marshal(&collector.ExportTraceServiceResponse{PartialSuccess: &collector.ExportTracePartialSuccess{RejectedSpans: 1}})
	require.NoError(t, err)
	submit(t, h, valid, 202)
	_, original, err := h.batch()
	require.NoError(t, err)
	for _, bad := range []struct {
		status int
		data   []byte
	}{{200, partial}, {200, []byte("malformed")}, {200, make([]byte, 65537)}, {403, nil}, {307, nil}, {0, nil}} {
		calls := 0
		h.client.Transport = transport(func(r *http.Request) (*http.Response, error) {
			calls++
			if bad.status == 0 {
				return nil, io.ErrUnexpectedEOF
			}
			resp, _ := reply(bad.status, bad.data)
			resp.Header.Set("Location", "https://other.example/")
			return resp, nil
		})
		// Space failures outside the rolling 30 second interval.
		next := h.now().Add(time.Minute)
		h.now = func() time.Time { return next }
		h.flush(t.Context())
		require.Equal(t, 1, calls)
		require.True(t, h.offline.Load())
		require.EqualValues(t, 1, depth(t, h, outbox))
	}
	path := h.db.Path()
	require.NoError(t, h.db.Close())
	h.db = database(t, path)
	_, recovered, err := h.batch()
	require.NoError(t, err)
	require.Equal(t, original, recovered)
	var sent atomic.Int32
	h.client.Transport = transport(func(r *http.Request) (*http.Response, error) {
		sent.Add(1)
		return reply(200, nil)
	})
	stop := h.Start(t.Context())
	require.Eventually(t, func() bool { return depth(t, h, outbox) == 0 }, time.Second, time.Millisecond)
	stop()
	require.EqualValues(t, 1, sent.Load())
}

func TestExporterDoesNotBlockOrLoseConcurrentWrites(t *testing.T) {
	h := fixture(t)
	for i := 0; i < batchSize; i++ {
		submit(t, h, valid, 202)
	}
	sending, release := make(chan struct{}), make(chan struct{})
	h.client.Transport = transport(func(r *http.Request) (*http.Response, error) {
		close(sending)
		select {
		case <-release:
			return reply(200, nil)
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	})
	done := make(chan bool, 1)
	go func() { done <- h.flush(t.Context()) }()
	<-sending
	submit(t, h, valid, 202)
	close(release)
	require.True(t, <-done)
	require.EqualValues(t, 1, depth(t, h, outbox))
	require.EqualValues(t, batchSize+1, totals(t, h)["core.start"].Count)
}

func TestPendingSpansCannotMoveToAnotherProject(t *testing.T) {
	h := fixture(t)
	submit(t, h, valid, 202)
	original := h.config
	sent := 0
	h.client.Transport = transport(func(r *http.Request) (*http.Response, error) {
		sent++
		return reply(200, nil)
	})
	h.config.Token = "other"
	h.flush(t.Context())
	submit(t, h, valid, 503)
	h.config = original
	h.config.Endpoint = "https://different.example/v1/traces"
	h.flush(t.Context())
	require.Zero(t, sent)
	require.EqualValues(t, 1, depth(t, h, outbox))
	h.config = original
	h.flush(t.Context())
	require.Equal(t, 1, sent)
	h.config.Token = "new"
	submit(t, h, valid, 202)
	h.flush(t.Context())
	require.Equal(t, 2, sent)
	require.Zero(t, depth(t, h, outbox))
}
