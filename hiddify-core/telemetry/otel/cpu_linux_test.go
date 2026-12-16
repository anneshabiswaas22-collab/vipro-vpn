package otel

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/sys/unix"
)

// Each batch represents two seconds at the enrollment limit of ten events
// per second. Compare connection reuse with a handshake per event. Include journal updates,
// sampling, protobuf encoding, TLS export and acknowledgement. Both peers
// run in this process. External identity checks and the Flutter UI are excluded.
func BenchmarkHook(b *testing.B) {
	b.Run("reuse", func(b *testing.B) { benchmarkHook(b, false) })
	b.Run("cold", func(b *testing.B) { benchmarkHook(b, true) })
}

func benchmarkHook(b *testing.B, cold bool) {
	db, err := bolt.Open(filepath.Join(b.TempDir(), "journal"), 0600, nil)
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(200)
	}))
	defer receiver.Close()
	h := New(Config{Endpoint: receiver.URL + "/i/v1/traces", Token: "test-project"}, db, receiver.Client(),
		func(*http.Request, string) (int, string) { return 200, "OK" })
	listener := httptest.NewTLSServer(h)
	defer listener.Close()
	client := listener.Client()
	client.Transport.(*http.Transport).DisableKeepAlives = cold
	cpu := func() int64 {
		var ts unix.Timespec
		if err := unix.ClockGettime(unix.CLOCK_PROCESS_CPUTIME_ID, &ts); err != nil {
			b.Fatal(err)
		}
		return ts.Nano()
	}
	const events = 20
	start := cpu()
	for b.Loop() {
		for i := 0; i < events; i++ {
			body := valid
			if i%5 == 0 {
				body = strings.Replace(body, "ok", "error", 1)
			}
			r, err := client.Post(listener.URL+Path, "application/json", strings.NewReader(body))
			if err != nil {
				b.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, r.Body)
			r.Body.Close()
			if r.StatusCode != 202 {
				b.Fatalf("status %d", r.StatusCode)
			}
		}
		h.flush(b.Context())
		if h.offline.Load() {
			b.Fatal("export failed")
		}
	}
	nanos := float64(cpu()-start) / float64(b.N*events)
	b.ReportMetric(nanos/1000, "cpu-us/event")
	b.ReportMetric(nanos*10/1e9*100, "core-%@10events/s")
}
