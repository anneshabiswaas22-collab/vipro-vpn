package dedicated

import (
	"context"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func localReceiver(t testing.TB, h http.HandlerFunc) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "s")
	ln, err := net.Listen("unix", path)
	require.NoError(t, err)
	server := &http.Server{Handler: h, ReadHeaderTimeout: time.Second}
	go server.Serve(ln)
	t.Cleanup(func() { server.Close() })
	return path
}

func modelReply(source string) []byte {
	return encode(map[string]any{
		"source_sha256": digest([]byte(source)), "evidence": Span{18, 24, "FAILED"}, "confidence_bp": 7500,
	})
}

func TestStructuredResponseAndPrivacy(t *testing.T) {
	_, source := summarize(report("READY"))
	raw := make(chan []byte, 1)
	socket := localReceiver(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/structured" || r.Method != "POST" {
			w.WriteHeader(400)
			return
		}
		data, _ := io.ReadAll(r.Body)
		raw <- data
		w.Write(modelReply(source))
	})
	model, err := newBridge(socket)
	require.NoError(t, err)
	got := analyze(t.Context(), report("READY"), model)
	require.Equal(t, "r38", got.Method)
	require.Equal(t, 3333, got.ConfidenceBP)
	require.Empty(t, got.FallbackReason)
	require.JSONEq(t, string(encode(map[string]any{
		"version": Version, "task": "regional_health_evidence", "source": source,
		"source_sha256": digest([]byte(source)), "schema": modelSchema(),
	})), string(<-raw))
}

func TestRejectUnverifiedResponsesAndSlowModel(t *testing.T) {
	for _, body := range []string{`{}`, `{"confidence_bp":1,"confidence_bp":2}`, `{"extra":true}`, `not JSON`} {
		socket := localReceiver(t, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, body) })
		model, err := newBridge(socket)
		require.NoError(t, err)
		a := analyze(t.Context(), report("READY"), model)
		require.Equal(t, "unverified_output", a.FallbackReason)
		require.Equal(t, "local", a.Method)
		require.Equal(t, "FAILED", a.Evidence.Status)
	}
	socket := localReceiver(t, func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	})
	model, err := newBridge(socket)
	require.NoError(t, err)
	start := time.Now()
	a := analyze(t.Context(), report("READY"), model)
	elapsed := time.Since(start)
	require.Equal(t, "provider_unavailable", a.FallbackReason)
	t.Logf("unresponsive adapter fallback: %v", elapsed)
	require.Less(t, elapsed, 500*time.Millisecond)
}

func TestRetriesBreakerAndNoRedirects(t *testing.T) {
	var calls, probes atomic.Int32
	var healthy atomic.Bool
	socket := localReceiver(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			probes.Add(1)
			if !healthy.Load() {
				w.WriteHeader(503)
			}
			return
		}
		switch calls.Add(1) {
		case 1, 3:
			w.WriteHeader(429)
		case 2:
			w.WriteHeader(503)
		case 4:
			io.WriteString(w, "success")
		case 5:
			http.Redirect(w, r, "/unexpected", 307)
		default:
			io.WriteString(w, strings.Repeat("!", 4097))
		}
	})
	model, err := newBridge(socket)
	require.NoError(t, err)
	call := func() ([]byte, error) { return model.post(t.Context(), "/test", nil, http.Header{}) }
	data, err := call()
	require.NoError(t, err)
	require.Equal(t, "success", string(data))
	require.EqualValues(t, 4, calls.Load())
	for range 6 {
		_, err = call()
		require.Error(t, err)
	}
	require.EqualValues(t, 9, calls.Load())
	model.retryAt = time.Now().Add(-time.Second)
	require.False(t, model.ready(t.Context()))
	healthy.Store(true)
	require.False(t, model.ready(t.Context()))
	model.retryAt = time.Now().Add(-time.Second)
	require.True(t, model.ready(t.Context()))
	require.EqualValues(t, 2, probes.Load())
	require.Empty(t, model.failures)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = model.post(ctx, "/test", nil, http.Header{})
	require.Error(t, err)
}

func BenchmarkStructuredInference(b *testing.B) {
	r := report("READY")
	_, source := summarize(r)
	socket := localReceiver(b, func(w http.ResponseWriter, _ *http.Request) { w.Write(modelReply(source)) })
	model, err := newBridge(socket)
	require.NoError(b, err)
	samples := make([]time.Duration, 0, b.N)
	b.ResetTimer()
	for range b.N {
		start := time.Now()
		a := analyze(b.Context(), r, model)
		samples = append(samples, time.Since(start))
		if a.Method != "r38" {
			b.Fatal(a)
		}
	}
	b.StopTimer()
	slices.Sort(samples)
	b.ReportMetric(float64(samples[(95*len(samples)-1)/100])/float64(time.Millisecond), "ms/p95")
}
