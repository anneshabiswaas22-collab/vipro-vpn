package fleet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hiddify/hiddify-core/core/fleet/policy"
	bolt "go.etcd.io/bbolt"
)

func token(role string) string { return digest([]byte("fixture-" + role)) }

func fixture() Config {
	var cfg Config
	for i, name := range []string{"east", "west"} {
		cfg.Tenants = append(cfg.Tenants, Tenant{
			ID: name, AdminSHA256: digest([]byte(token(name))), SigningSeed: bytes.Repeat([]byte{byte(i + 1)}, 32),
			Devices: []Device{
				{ID: "laptop", TokenSHA256: digest([]byte(token(name + "-laptop"))), Router: true, AllowLAN: true},
				{ID: "unit", TokenSHA256: digest([]byte(token(name + "-unit")))},
			},
		})
	}
	return cfg
}

func request() policy.Request {
	return policy.Request{Version: policy.Version, Revision: 1, DeviceID: "laptop", Mode: "router", KillSwitch: true, AllowLAN: true}
}

func start(t testing.TB, cfg Config, hook Hook) *Service {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "state"), cfg, hook)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func waitJob(t testing.TB, s *Service, j Job, want string) Job {
	t.Helper()
	until := time.Now().Add(3 * time.Second)
	for time.Now().Before(until) {
		got, err := s.lookup(s.accounts[j.TenantID], j.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.terminal() {
			if got.Status != want || len(got.Events) != 3 {
				t.Fatalf("wanted %s, got %+v", want, got)
			}
			return got
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("job did not complete")
	return Job{}
}

func api(s *Service, role, method, path, body, key string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, Path+path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token(role))
	r.Header.Set("Content-Type", "application/json")
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func TestRolloutAndSDK(t *testing.T) {
	cfg := fixture()
	beat := filepath.Join(t.TempDir(), "beat")
	cfg.Tenants[0].Heartbeat = beat
	writeBeat := func(value string) {
		t.Helper()
		if err := os.WriteFile(beat, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeBeat(fmt.Sprintf(`{"seen_at":%q,"up_seconds":10}`, time.Now().UTC().Format(time.RFC3339)))
	s := start(t, cfg, nil)
	server := httptest.NewServer(s)
	defer server.Close()
	client := func(name string) *Client {
		c, err := NewClient(server.Listener.Addr().String(), token(name))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	ctx := t.Context()
	east, west, reader := client("east"), client("west"), client("east-laptop")
	in := request()
	j, err := east.Submit(ctx, "k", in)
	if err != nil || j.Status != "queued" {
		t.Fatal(j, err)
	}
	waitJob(t, s, j, "published")
	status, err := east.Job(ctx, j.ID)
	if err != nil || status.Status != "published" || status.Document != nil {
		t.Fatal(status, err)
	}
	pin := s.accounts["east"].enrollment(in)
	raw, err := reader.Fetch(ctx, pin)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := policy.Verify(raw, pin); err != nil || p.TenantID != "east" || !p.AllowLAN {
		t.Fatal(p, err)
	}
	if _, err := reader.Fetch(ctx, s.accounts["west"].enrollment(in)); err == nil {
		t.Fatal("wrong signer")
	}
	again, err := east.Submit(ctx, "k", in)
	if err != nil || again.ID != j.ID || again.Status != "published" || again.Document != nil {
		t.Fatal(again, err)
	}
	if _, err := west.Job(ctx, j.ID); err == nil {
		t.Fatal("tenant exposure")
	}
	other, err := west.Submit(ctx, "k", in)
	if err != nil || other.ID == j.ID {
		t.Fatal("tenant key collision", err)
	}
	fallback := waitJob(t, s, other, "degraded")
	if fallback.Document.AllowLAN || !fallback.Document.KillSwitch {
		t.Fatal("unsafe fallback")
	}
	for _, value := range []string{"invalid", `{"seen_at":"1990-01-01T00:00:00Z"}`, `{"seen_at":"2099-01-01T00:00:00Z"}`, strings.Repeat("a", 5000)} {
		writeBeat(value)
		raw, err := reader.Fetch(ctx, pin)
		if err != nil {
			t.Fatal(err)
		}
		p, err := policy.Verify(raw, pin)
		if err != nil || !p.Degraded || p.AllowLAN || !p.KillSwitch {
			t.Fatalf("unsafe read %+v %v", p, err)
		}
	}
	if _, err := reader.Submit(ctx, "k", in); err == nil {
		t.Fatal("reader submitted job")
	}
	if _, err := reader.Job(ctx, j.ID); err == nil {
		t.Fatal("reader saw history")
	}
	if _, err := client("east-unit").Fetch(ctx, pin); err == nil {
		t.Fatal("other device received document")
	}
	if _, err := west.Job(ctx, "../policy"); err == nil {
		t.Fatal("invalid path")
	}
	if _, err := east.Submit(ctx, "", in); err == nil {
		t.Fatal("empty key")
	}
	for _, addr := range []string{"localhost:20", "0.0.0.0:20", "[::]:20", "127.0.0.1:4/other"} {
		if _, err := NewClient(addr, token("east")); err == nil {
			t.Errorf("accepted %s", addr)
		}
	}
}

func TestInvalidRequestsAndIsolation(t *testing.T) {
	s := start(t, fixture(), nil)
	body, _ := json.Marshal(request())
	raw := string(body)
	for _, tc := range []struct {
		who, method, path, body, key string
		status                       int
	}{
		{"bad", "GET", "/policy", "", "", 401},
		{"east", "POST", "", raw, "", 400},
		{"east", "POST", "", raw, "x y", 400},
		{"east", "POST", "", raw + "{}", "k", 400},
		{"east", "POST", "", strings.Replace(raw, "internal.core.v1", "v2", 1), "k", 400},
		{"east", "POST", "", strings.Replace(raw, "true", "false", 1), "k", 400},
		{"east", "POST", "", strings.Replace(raw, "laptop", "unknown", 1), "k", 403},
		{"east", "POST", "", strings.Replace(raw, "laptop", "unit", 1), "k", 403},
		{"east", "POST", "", strings.Replace(raw, "{", `{"tenant_id":"west",`, 1), "k", 400},
		{"east", "POST", "", strings.Repeat("x", 4097), "k", 413},
		{"east", "GET", "/policy", "", "", 404},
		{"east-laptop", "GET", "/policy?device_id=unit", "", "", 400},
		{"east-laptop", "GET", "/policy", "", "", 404},
		{"east-laptop", "POST", "", raw, "k", 403},
		{"east", "GET", "/" + strings.Repeat("a", 64) + "/events", "", "", 404},
		{"east", "GET", "/../policy", "", "", 404},
		{"east", "DELETE", "", "", "", 404},
	} {
		w := api(s, tc.who, tc.method, tc.path, tc.body, tc.key)
		var p Problem
		if w.Code != tc.status || json.Unmarshal(w.Body.Bytes(), &p) != nil || p.Code == "" || p.CorrelationID == "" || p.CorrelationID != w.Header().Get("X-Correlation-ID") || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s: %d want %d, %s", tc.method, tc.path, w.Code, tc.status, w.Body.String())
		}
	}
	r := httptest.NewRequest("POST", Path, strings.NewReader(raw))
	r.Header.Set("Authorization", "Bearer "+token("east"))
	r.Header.Set("Idempotency-Key", "x")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 415 {
		t.Fatal(w.Code)
	}
	r.Header.Add("Authorization", "Bearer "+token("west"))
	w = httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatal("ambiguous credentials")
	}
}

func TestConcurrentReplayAndStream(t *testing.T) {
	// Concurrent database writes may take longer than the hook deadline on
	// busy runners. Advance time only once all replay checks have finished
	// and the stream is waiting for the hook, keeping both deadlines intact.
	synctest.Test(t, concurrentReplayAndStream)
}

func concurrentReplayAndStream(t *testing.T) {
	cfg := fixture()
	cfg.Tenants[0].Hook = module(t, 0x41, 2)
	gate := make(chan struct{})
	var calls atomic.Int32
	s := start(t, cfg, func(ctx context.Context, _ []byte, _, _ bool) (byte, error) {
		calls.Add(1)
		select {
		case <-gate:
			return 2, nil
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	})
	var created atomic.Int32
	var wg sync.WaitGroup
	raw, _ := json.Marshal(request())
	for range 32 {
		wg.Go(func() {
			w := api(s, "east", "POST", "", string(raw), "same")
			if w.Code == 202 {
				created.Add(1)
			} else if w.Code != 200 {
				t.Error(w.Code, w.Body.String())
			}
		})
	}
	wg.Wait()
	if created.Load() != 1 {
		t.Fatal("multiple jobs", created.Load())
	}
	a := s.accounts["east"]
	j, _, err := s.submit(a, "same", request())
	if err != nil {
		t.Fatal(err)
	}
	next := request()
	next.Revision++
	if _, _, err := s.submit(a, "same", next); err != errConflict {
		t.Fatal(err)
	}
	if _, _, err := s.submit(a, "new", next); err != errConflict {
		t.Fatal(err)
	}
	url := "/" + j.ID + "/events"
	if w := api(s, "west", "GET", url, "", ""); w.Code != 404 {
		t.Fatal("cross-tenant stream", w.Code)
	}
	time.AfterFunc(15*time.Millisecond, func() { close(gate) })
	w := api(s, "east", "GET", url, "", "")
	if w.Code != 200 || calls.Load() != 1 || strings.Count(w.Body.String(), "event: "+policy.EventType) != 3 || !strings.Contains(w.Body.String(), `"status":"degraded"`) {
		t.Fatal(w.Code, w.Body.String())
	}
	for cursor, want := range map[string]int{"1": 200, "3": 204, "4": 400, "-1": 400, "bad": 400} {
		r := httptest.NewRequest("GET", Path+url, nil)
		r.Header.Set("Authorization", "Bearer "+token("east"))
		r.Header.Set("Last-Event-ID", cursor)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != want || cursor == "1" && (strings.Contains(w.Body.String(), "id: 1\n") || !strings.Contains(w.Body.String(), "id: 2\n")) {
			t.Error(cursor, w.Code, w.Body.String())
		}
	}
	if w := api(s, "east", "POST", "", string(raw), "different"); w.Code != 409 {
		t.Fatal("revision rollback", w.Code)
	}
}

func TestHookTimeoutReleasesPendingSlot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := fixture()
		cfg.Tenants[0].Hook = module(t, 0x41, 1)
		s := start(t, cfg, func(ctx context.Context, _ []byte, _, _ bool) (byte, error) {
			<-ctx.Done()
			return 1, nil // Even a late positive vote must fail closed.
		})
		account := s.accounts["east"]
		j, _, err := s.submit(account, "timeout", request())
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		before := time.Now()
		time.Sleep(249 * time.Millisecond)
		synctest.Wait()
		if _, _, err := s.submit(account, "retry", request()); err != errConflict {
			t.Fatalf("expected pending conflict, got %v", err)
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		got, err := s.lookup(account, j.ID)
		if err != nil || got.Status != "hook_failed" || got.Document != nil || time.Since(before) != 250*time.Millisecond {
			t.Fatalf("expected a failed hook with no published document at the deadline, got %+v, %v", got, err)
		}
		if _, created, err := s.submit(account, "retry", request()); err != nil || !created {
			t.Fatalf("pending slot was not released, created=%v err=%v", created, err)
		}
	})
}

func TestCheckpointRecoveryAndCorruption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	cfg := fixture()
	cfg.Tenants[0].Hook = module(t, 0x41, 1)
	entered := make(chan struct{})
	s, err := Open(path, cfg, func(ctx context.Context, _ []byte, _, _ bool) (byte, error) {
		close(entered)
		<-ctx.Done()
		return 0, ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	j, _, err := s.submit(s.accounts["east"], "once", request())
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("no hook")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	var n atomic.Int32
	s, err = Open(path, cfg, func(context.Context, []byte, bool, bool) (byte, error) {
		switch n.Add(1) {
		case 1:
			return 1, nil
		case 2:
			return 0, nil
		default:
			return 0, errors.New("worker crashed")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	a := s.accounts["east"]
	active := waitJob(t, s, j, "degraded")
	if replay, newJob, err := s.submit(a, "once", request()); err != nil || newJob || replay.ID != j.ID {
		t.Fatal("replay after restart", err)
	}
	r := request()
	r.Revision = 2
	for _, state := range []string{"denied", "hook_failed"} {
		next, _, err := s.submit(a, state, r)
		if err != nil {
			t.Fatal(err)
		}
		if waitJob(t, s, next, state).Document != nil {
			t.Fatal("refusal published")
		}
		got, err := s.current(principal{a, "laptop"})
		if err != nil || got.Revision != active.Request.Revision {
			t.Fatal("lost good document", err)
		}
	}
	err = s.db.Update(func(tx *bolt.Tx) error {
		b := a.bucket(tx)
		data := bytes.Replace(b.Get([]byte(j.ID)), []byte("queued"), []byte("forged"), 1)
		return b.Put([]byte(j.ID), data)
	})
	if err != nil {
		t.Fatal(err)
	}
	if w := api(s, "east-laptop", "GET", "/policy", "", ""); w.Code != 500 {
		t.Fatal("corrupt policy escaped", w.Code)
	}
	if _, _, err := s.submit(a, "once", request()); err != errCorrupt {
		t.Fatal(err)
	}
	if _, _, err := s.submit(a, "other", r); err != errCorrupt {
		t.Fatal(err)
	}
}

func TestConfigRejected(t *testing.T) {
	for _, mutate := range []func(*Config){
		func(c *Config) { c.Tenants = nil },
		func(c *Config) { c.Tenants[0].SigningSeed = nil },
		func(c *Config) { c.Tenants[0].ID = "bad/id" },
		func(c *Config) { c.Tenants[0].Hook = []byte("untrusted") },
		func(c *Config) { c.Tenants[0].AdminSHA256 = "invalid" },
		func(c *Config) { c.Tenants[0].Devices[0].TokenSHA256 = c.Tenants[1].AdminSHA256 },
		func(c *Config) { c.Tenants[0].Devices[0].TokenSHA256 = c.Tenants[0].AdminSHA256 },
		func(c *Config) { c.Tenants[0].Devices[0].ID = "unit" },
	} {
		cfg := fixture()
		mutate(&cfg)
		if s, err := Open(filepath.Join(t.TempDir(), "state"), cfg, nil); err == nil {
			s.Close()
			t.Fatal("accepted invalid config")
		}
	}
}

func FuzzTenantIsolation(f *testing.F) {
	s := start(f, fixture(), nil)
	j, _, err := s.submit(s.accounts["east"], "east", request())
	if err != nil {
		f.Fatal(err)
	}
	waitJob(f, s, j, "degraded")
	f.Add("west", j.ID, false)
	f.Add("west-laptop", j.ID, true)
	f.Add("east-laptop", j.ID, false)
	f.Fuzz(func(t *testing.T, role, id string, events bool) {
		if role == "east" || len(role) > 100 || !jobID.MatchString(id) {
			return
		}
		path := "/" + id
		if events {
			path += "/events"
		}
		w := api(s, role, http.MethodGet, path, "", "")
		if w.Code < 400 || strings.Contains(w.Body.String(), j.ID) {
			t.Fatal("job disclosed")
		}
	})
}

func (a *account) enrollment(r policy.Request) string {
	return fmt.Sprintf("%s/%s/%d/%x", a.id, r.DeviceID, r.Revision, a.key.Public())
}
