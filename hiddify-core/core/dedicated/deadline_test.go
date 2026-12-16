package dedicated

import (
	"net/http"
	"testing"
	"time"
)

type stalledModelTransport struct{}

func (stalledModelTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	<-req.Context().Done()
	return nil, req.Context().Err()
}
func TestStalledModelFallbackBudget(t *testing.T) {
	for _, state := range []string{"DEGRADED", "READY"} {
		model := &bridge{client: &http.Client{Transport: stalledModelTransport{}}}
		start := time.Now()
		got := analyze(t.Context(), report(state), model)
		elapsed := time.Since(start)
		t.Logf("pool %s, method %s, fallback %s after %v", state, got.Method, got.FallbackReason, elapsed)
		if elapsed >= 35*time.Millisecond {
			t.Errorf("fallback exceeded 35ms")
		}
	}
}

func TestStalledModelTripsCircuit(t *testing.T) {
	model := &bridge{client: &http.Client{Transport: stalledModelTransport{}}}
	for range 5 {
		got := analyze(t.Context(), report("READY"), model)
		if got.Method != "local" || got.FallbackReason != "provider_unavailable" {
			t.Fatal(got)
		}
	}
	if model.ready(t.Context()) {
		t.Fatal("circuit remained open to requests after repeated timeouts")
	}
}
