package resilienthttp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestSSRFBlocklist(t *testing.T) {
	blocked := []string{
		"http://127.0.0.1:8080/admin",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.1/internal",
		"http://192.168.1.1/router",
		"http://localhost/secret",
		"file:///etc/passwd",
	}
	for _, raw := range blocked {
		if err := ValidateURL(raw, false); err == nil {
			t.Fatalf("expected SSRF block for %s, got nil", raw)
		}
	}
}

func TestRetriesAndPerTenantCircuitBreaker(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if n <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client := NewClient(Config{
		ProviderCode:         "OWN20_PROVIDER_UNAVAILABLE",
		MaxRetries:           3,
		FailureLimit:         5,
		Window:               30 * time.Second,
		BaseBackoff:          5 * time.Millisecond,
		AllowLoopbackForTest: true,
	})

	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	resp, err := client.Do(context.Background(), "tenant-a", req)
	if err != nil {
		t.Fatalf("expected retry success, got %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	// Now force 5 failures on tenant-b and verify circuit opens for tenant-b only.
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer failSrv.Close()

	failReq, _ := http.NewRequest(http.MethodGet, failSrv.URL, nil)
	_, _ = client.Do(context.Background(), "tenant-b", failReq)
	_, err = client.Do(context.Background(), "tenant-b", failReq)
	if !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("expected ErrCircuitOpen, got %v", err)
	}
	if !client.IsCircuitOpen("tenant-b") {
		t.Fatal("expected tenant-b circuit open")
	}
	if client.IsCircuitOpen("tenant-a") {
		t.Fatal("tenant-a circuit must remain isolated and closed")
	}
}
