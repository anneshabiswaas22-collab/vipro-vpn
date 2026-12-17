package zerotrust

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRESTBatchTurnaround(t *testing.T) {
	s := jobService(t, t.TempDir(), func(context.Context, string) bool { return true })
	srv := httptest.NewServer(NewHandler(s, func(token string) (string, bool, bool) { return "alpha", true, token == "writer" }))
	defer srv.Close()
	p, _ := json.Marshal(fullPolicy())
	var wg sync.WaitGroup
	times := make([]time.Duration, 80)
	var delayed atomic.Int64
	var retries atomic.Int64
	start := time.Now()
	for i := range times {
		wg.Go(func() {
			for tries := 0; tries < 2; tries++ {
				req, _ := http.NewRequestWithContext(t.Context(), "POST", srv.URL+Path, bytes.NewReader(p))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Authorization", "Bearer writer")
				req.Header.Set("Idempotency-Key", strconv.Itoa(i))
				resp, err := srv.Client().Do(req)
				if err != nil {
					t.Error(err)
					return
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode == 429 {
					if tries == 0 {
						delayed.Add(1)
					}
					retries.Add(1)
					sec, err := strconv.Atoi(resp.Header.Get("Retry-After"))
					if err != nil {
						t.Error(err)
						return
					}
					time.Sleep(time.Duration(sec) * time.Second)
					continue
				}
				if resp.StatusCode != 202 {
					t.Errorf("unexpected code %d", resp.StatusCode)
					return
				}
				req, _ = http.NewRequestWithContext(t.Context(), "GET", srv.URL+resp.Header.Get("Location")+"/events", nil)
				req.Header.Set("Authorization", "Bearer writer")
				resp, err = srv.Client().Do(req)
				if err != nil {
					t.Error(err)
					return
				}
				raw, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil || !strings.Contains(string(raw), "succeeded") {
					t.Error("not complete")
					return
				}
				times[i] = time.Since(start)
				return
			}
			t.Error("job never accepted")
		})
	}
	wg.Wait()
	slices.Sort(times)
	t.Logf("80 requests of 256 rules: %d delayed on first attempt, %d retries total, p95 %v, batch %v", delayed.Load(), retries.Load(), times[75], times[79])
	if times[75] >= 650*time.Millisecond {
		t.Error("outside F02 650ms p95 budget at 5x burst")
	}
}
