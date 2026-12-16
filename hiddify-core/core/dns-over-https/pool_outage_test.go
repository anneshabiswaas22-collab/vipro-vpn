package shield

import (
	"github.com/miekg/dns"
	"io"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

func TestMidflightPoolOutage(t *testing.T) {
	pool := filepath.Join(t.TempDir(), "running.json")
	recorded := make(chan time.Time, 1)
	h := launch(t, func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		heartbeat(t, pool, "NO_AVAILABLE_PROXIES", time.Now())
		recorded <- time.Now()
		select {
		case <-r.Context().Done():
		case <-time.After(6 * time.Second):
		}
	}, func(a *Account, _ string) { a.PoolHeartbeat = pool })
	heartbeat(t, pool, "STARTED", time.Now())
	r := h.schedule(t, protect(), "initial")
	await(t, h.tenants[0], r.ID, time.Second)
	m := h.resolve(t, "normal.example.", false)
	elapsed := time.Since(<-recorded)
	t.Logf("DNS response %d after %v since loss of pool", m.Rcode, elapsed)
	if m.Rcode != dns.RcodeServerFailure || elapsed >= 500*time.Millisecond {
		t.Errorf("expected safe fallback in <500ms")
	}
}
