package otel

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"
)

const valid = `{"version":"contracts.telemetry.otel.v1","tenant_id":"acme","operation":"core.start","outcome":"ok","duration_us":"42"}`

func database(t *testing.T, path string) *bolt.DB {
	t.Helper()
	db, err := bolt.Open(path, 0600, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	return db
}

func fixture(t *testing.T) *Hook {
	t.Helper()
	db := database(t, filepath.Join(t.TempDir(), "journal"))
	h := New(Config{Endpoint: "https://owner.example/i/v1/traces", Token: "project-token"}, db, http.DefaultClient,
		func(r *http.Request, tenant string) (int, string) {
			if tenant != "acme" {
				return 403, "PERMISSION_DENIED"
			}
			return 200, "OK"
		})
	h.now = func() time.Time { return time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC) }
	h.wait = func(context.Context, int) error { return nil }
	return h
}

func submit(t *testing.T, h *Hook, data string, status int) response {
	t.Helper()
	r := httptest.NewRequest("POST", Path, strings.NewReader(data))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	require.Equal(t, status, w.Code, w.Body.String())
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	var d response
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &d))
	require.NotEmpty(t, d.ID)
	return d
}

func depth(t *testing.T, h *Hook, name []byte) uint64 {
	t.Helper()
	var n uint64
	require.NoError(t, h.db.View(func(tx *bolt.Tx) error {
		if b := tx.Bucket(name); b != nil {
			n = b.Sequence()
			require.Equal(t, int(n), b.Stats().KeyN)
		}
		return nil
	}))
	return n
}

func totals(t *testing.T, h *Hook) map[string]window {
	t.Helper()
	m := map[string]window{}
	require.NoError(t, h.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(windows)
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			var w window
			if err := json.Unmarshal(v, &w); err != nil {
				return err
			}
			m[strings.SplitN(string(k), "/", 2)[1]] = w
			return nil
		})
	}))
	return m
}

func TestConfig(t *testing.T) {
	c := fixture(t).config
	require.True(t, c.Valid())
	c.HealthPath = "/_liveness"
	require.True(t, c.Valid())
	c.HealthPath = "/unexpected"
	require.False(t, c.Valid())
	c.HealthPath = ""
	require.True(t, Config{LocalOnly: true}.Valid())
	require.True(t, Config{Endpoint: "https://collector.example/v1/traces", Token: "secret", PricePerThousand: 1000, CostThreshold: 100}.Valid())
	for _, bad := range []Config{{}, {LocalOnly: true, Endpoint: c.Endpoint}, {LocalOnly: true, Token: "x"}, {LocalOnly: true, SlowMS: -1}, {Endpoint: c.Endpoint}, {Endpoint: c.Endpoint, Token: "x\ny"}, {LocalOnly: true, PricePerThousand: 1}, {LocalOnly: true, CostThreshold: 1}} {
		require.False(t, bad.Valid())
	}
	for _, url := range []string{"http://host/v1/traces", "https://user@host/v1/traces", "https://host/v1/logs", "https://host/i/v1/traces?token=x", "https://host/v1/traces#x", "https://host/v1/%74races"} {
		c.Endpoint = url
		require.False(t, c.Valid(), url)
	}
}

func TestOWN14Contract(t *testing.T) {
	h := fixture(t)
	require.Equal(t, "PERMISSION_DENIED", submit(t, h, strings.Replace(valid, "acme", "other", 1), 403).Code)
	for _, bad := range []string{valid + "{}", valid + strings.Repeat(" ", 1024), "null", "{}", `{"message":"secret",` + valid[1:], `{"tenant_id":"acme",` + valid[1:],
		strings.Replace(valid, ".v1", ".v2", 1), strings.Replace(valid, "ok", "failed", 1), strings.Replace(valid, "core.start", "ai.import_tip", 1),
		strings.Replace(valid, "duration_us", "bytes", 1), strings.Replace(valid, "duration_us", "Duration_us", 1),
		strings.Replace(valid, "42", "-1", 1), strings.Replace(valid, "42", "01", 1), strings.Replace(valid, "42", "86400000001", 1),
		strings.Replace(valid, `"42"`, "42", 1), `{"bytes":"7",` + valid[1:]} {
		require.Equal(t, "INVALID_REQUEST", submit(t, h, bad, 400).Code)
	}
	require.Empty(t, totals(t, h))
	require.Zero(t, depth(t, h, outbox))
	d := submit(t, h, valid, 202)
	require.Equal(t, "OK", d.Code)
	require.True(t, d.Sampled)
	require.False(t, d.Degraded || d.Retryable)
	traffic := strings.NewReplacer("core.start", "core.traffic", "duration_us", "bytes").Replace(valid)
	submit(t, h, traffic, 202)
	submit(t, h, strings.Replace(traffic, "ok", "error", 1), 400)
	submit(t, h, strings.Replace(traffic, "42", "999999999999999999", 1), 400)
	submit(t, h, strings.NewReplacer("core.start", "core.restart", "ok", "cancelled").Replace(valid), 202)
	submit(t, h, strings.NewReplacer("core.start", "protocol.import", "ok", "error").Replace(valid), 202)
	require.EqualValues(t, 4, depth(t, h, outbox))
	require.Equal(t, window{Count: 1, Sampled: 1, Bytes: 42}, totals(t, h)["core.traffic"])
	require.EqualValues(t, 1, totals(t, h)["protocol.import"].Errors)
}

func TestLocalOnlyAndWindowRetention(t *testing.T) {
	h := fixture(t)
	h.config = Config{LocalOnly: true, SlowMS: 1, PricePerThousand: 2000, CostThreshold: 160}
	stop := h.Start(t.Context())
	defer stop()
	require.Equal(t, "LOCAL_ONLY", submit(t, h, valid, 202).Code)
	h.RecordAI(false, 1000, 80)
	h.RecordAI(true, 99, 10_000_001)
	require.Equal(t, window{Count: 2, Sampled: 2, Tokens: 80, Cost: 160, CostAnomalies: 1, Errors: 1, Slow: 1, DurationUS: 1099}, totals(t, h)["ai.import_tip"])
	require.EqualValues(t, 3, depth(t, h, local))
	require.Zero(t, depth(t, h, outbox))
	now := h.now()
	h.now = func() time.Time { return now.Add(59 * time.Minute) }
	submit(t, h, valid, 202)
	require.Contains(t, totals(t, h), "ai.import_tip")
	h.now = func() time.Time { return now.Add(60 * time.Minute) }
	submit(t, h, valid, 202)
	require.NotContains(t, totals(t, h), "ai.import_tip")
}

func TestAdaptiveSelection(t *testing.T) {
	for depth, want := range map[uint64]int{0: 1000, 499: 1000, 500: 100, 899: 100, 900: 10, 1000: 10} {
		kept := 0
		for i := 0; i < 1000; i++ {
			var o observation
			binary.BigEndian.PutUint32(o.ID[:], uint32(i))
			if choose(o, depth) {
				kept++
			}
			for _, tail := range []observation{{Outcome: "error"}, {Slow: true}, {CostAnomaly: true}, {Bytes: 50}, {Tokens: 90}} {
				tail.ID = o.ID
				if !choose(tail, depth) {
					t.Fatalf("lost tail at %d", depth)
				}
			}
		}
		require.Equal(t, want, kept)
	}
}

func TestFullQueuePrefersPriorityAndCountsUnsampled(t *testing.T) {
	h := fixture(t)
	// Fill with one ordinary span and 999 slow ones.
	submit(t, h, valid, 202)
	slow := strings.Replace(valid, "42", "1000000", 1)
	for i := 1; i < capacity; i++ {
		submit(t, h, slow, 202)
	}
	submit(t, h, valid, 202)
	require.Equal(t, window{Count: 1001, Sampled: 1000, Slow: 999, DurationUS: 999000084}, totals(t, h)["core.start"])
	failure := strings.Replace(valid, "ok", "error", 1)
	require.True(t, submit(t, h, failure, 202).Sampled)
	require.EqualValues(t, capacity, depth(t, h, outbox))
	before := totals(t, h)
	d := submit(t, h, "["+valid+","+failure+"]", 503)
	require.Equal(t, before, totals(t, h))
	require.Equal(t, unavailable, d.Code)
	require.True(t, d.Retryable)
	require.False(t, d.Sampled)
	require.EqualValues(t, 1, totals(t, h)["core.start"].Errors)
	h.RecordAI(true, 42, 80)
	require.Equal(t, window{Count: 1, Tokens: 80, DurationUS: 42, Errors: 1}, totals(t, h)["ai.import_tip"])
	require.NoError(t, h.db.View(func(tx *bolt.Tx) error {
		k, _ := tx.Bucket(outbox).Cursor().Last()
		require.Zero(t, k[0])
		return nil
	}))
}

func TestBatchIsAtomicAndTenantBound(t *testing.T) {
	h := fixture(t)
	for _, body := range []string{"[]", "[null]", "[[" + valid + "]]", "[" + valid + ",{}]", "[" + valid + "," + strings.Replace(valid, "acme", "another", 1) + "]", "[" + strings.Repeat(valid+",", 32) + valid + "]", "[" + valid + "]{}", strings.Repeat(" ", 16384) + valid} {
		submit(t, h, body, 400)
	}
	require.Empty(t, totals(t, h))
	require.Zero(t, depth(t, h, outbox))
	authorized := 0
	h.authorize = func(r *http.Request, tenant string) (int, string) {
		authorized++
		require.Equal(t, "acme", tenant)
		return 200, "OK"
	}
	require.True(t, submit(t, h, "["+strings.Repeat(valid+",", 31)+strings.Replace(valid, "ok", "error", 1)+"]", 202).Sampled)
	require.Equal(t, 1, authorized)
	require.EqualValues(t, 32, depth(t, h, outbox))
	require.Equal(t, window{Count: 32, Sampled: 32, Errors: 1, DurationUS: 1344}, totals(t, h)["core.start"])
}

func TestReservedCostAnomalySurvivesPressure(t *testing.T) {
	h := fixture(t)
	h.config.PricePerThousand = 1000
	h.config.CostThreshold = 1
	for range capacity - 1 {
		require.True(t, h.ReserveAI())
	}
	require.True(t, h.ReserveAI())
	require.False(t, h.ReserveAI())
	errorEvent := strings.Replace(valid, "ok", "error", 1)
	require.True(t, submit(t, h, errorEvent, 503).Retryable)
	h.RecordAI(true, 1000, 80)
	require.EqualValues(t, 1, depth(t, h, outbox))
	require.EqualValues(t, 1, totals(t, h)["ai.import_tip"].CostAnomalies)
	require.EqualValues(t, 1, totals(t, h)["ai.import_tip"].Sampled)
	require.False(t, h.ReserveAI())
	h.RecordAI(false, 1, 0)
	// Ordinary successful usage can be evicted, unlike the first anomaly.
	require.True(t, submit(t, h, errorEvent, 202).Sampled)
	require.True(t, submit(t, h, errorEvent, 503).Retryable)
	require.EqualValues(t, 2, depth(t, h, outbox))
}
