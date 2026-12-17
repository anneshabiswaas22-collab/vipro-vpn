package shield

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// A fresh reader can arrive after the database commit, without waiting for
// the scheduler's notification. Its very first applied receipt must be safe
// to act on. No other job can supersede this policy during the check.
func TestAppliedReceiptFollowsPublication(t *testing.T) {
	dir, _, _ := setup(t)
	ten := open(t, dir).tenants[0]
	j, _, err := ten.submit("initial", protect())
	require.NoError(t, err)
	finished := make(chan error, 1)
	go func() {
		_, err := ten.apply(t.Context())
		finished <- err
	}()
	require.Eventually(t, func() bool {
		receipt, _, err := ten.watch(j.ID)
		if err != nil || !receipt.done() {
			return false
		}
		active := ten.active.Load()
		if receipt.last().Status != "applied" || active == nil || active.ID != j.ID || !active.blocks("ads.example.") {
			t.Error("receipt became visible before DNS protection")
		}
		return true
	}, time.Second, time.Millisecond)
	select {
	case err := <-finished:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("scheduler did not finish publishing the policy")
	}
}

func TestMidflightPoolOutage(t *testing.T) {
	pool := filepath.Join(t.TempDir(), "running.json")
	recorded := make(chan time.Time, 1)
	h := launch(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		start := time.Now()
		select {
		case recorded <- start:
		default:
			t.Error("duplicate upstream DNS request")
			return
		}
		body := encode(map[string]string{"core_state": "NO_AVAILABLE_PROXIES", "seen_at": start.UTC().Format(time.RFC3339)})
		if err := os.WriteFile(pool, body, 0600); err != nil {
			t.Errorf("report pool outage: %v", err)
			return
		}
		select {
		case <-r.Context().Done():
		case <-time.After(6 * time.Second):
			t.Error("upstream DNS request was not cancelled")
		}
	}, func(a *Account, _ string) { a.PoolHeartbeat = pool })
	heartbeat(t, pool, "STARTED", time.Now())
	r := h.schedule(t, protect(), "initial")
	ten := h.tenants[0]
	j := await(t, ten, r.ID, time.Second)
	require.Equal(t, "applied", j.last().Status)
	require.NotNil(t, ten.active.Load())
	require.Equal(t, r.ID, ten.active.Load().ID)
	require.False(t, ten.degraded())
	m := h.resolve(t, "normal.example.", false)
	// A pre-flight rejection is not evidence of mid-flight cancellation.
	// The upstream must have started before this response was returned.
	select {
	case start := <-recorded:
		elapsed := time.Since(start)
		t.Logf("DNS response %d after %v since loss of pool", m.Rcode, elapsed)
		require.Equal(t, dns.RcodeServerFailure, m.Rcode)
		require.Less(t, elapsed, 500*time.Millisecond)
		require.True(t, ten.degraded())
	default:
		t.Fatalf("DNS response %d arrived without reaching the upstream", m.Rcode)
	}
}
