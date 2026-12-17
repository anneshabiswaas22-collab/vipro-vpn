package shield

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"
)

func TestLostAckAndTargetIsolation(t *testing.T) {
	secret := randomKey()
	key, _ := hex.DecodeString(secret)
	db, err := bolt.Open(filepath.Join(t.TempDir(), "inbox.db"), 0600, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	var effects, attempts atomic.Int32
	var mu sync.Mutex
	var payloads []string
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	h := launch(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fast" {
			w.WriteHeader(202)
			return
		}
		if r.URL.Path == "/fatal" {
			w.WriteHeader(400)
			return
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil || r.Header.Get("Content-Type") != "application/cloudevents+json" || strings.Contains(string(raw), "ads.example") {
			t.Error("invalid webhook payload")
			w.WriteHeader(400)
			return
		}
		mu.Lock()
		payloads = append(payloads, string(raw))
		mu.Unlock()
		err = Receive(db, key, raw, r.Header.Get("X-Vipro-Signature"), func(tx *bolt.Tx, e CloudEvent) error {
			if e.ID != r.Header.Get("Idempotency-Key") || e.Type != EventType || e.Data.Mode != "protect" {
				return ErrInvalid
			}
			b, err := tx.CreateBucketIfNotExists([]byte("effects"))
			if err != nil {
				return err
			}
			effects.Add(1)
			return b.Put([]byte(e.ID), []byte(e.Data.Checksum))
		})
		if err != nil {
			t.Error(err)
			w.WriteHeader(500)
			return
		}
		switch attempts.Add(1) {
		case 1:
			close(entered)
			<-release
			w.WriteHeader(503) // committed, acknowledgement lost
		case 2:
			w.WriteHeader(429)
		default:
			w.WriteHeader(204)
		}
	}, func(a *Account, url string) {
		a.Targets = []Target{{"slow", url + "/slow", secret}, {"fast", url + "/fast", randomKey()}, {"fatal", url + "/fatal", randomKey()}}
	})
	defer unblock()
	ten := h.tenants[0]
	req := protect()
	req.Target = "slow"
	slow := h.schedule(t, req, "slow")
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("first delivery never arrived")
	}
	req.Target = "fast"
	fast := h.schedule(t, req, "fast")
	require.Equal(t, "delivered", await(t, ten, fast.ID, time.Second).last().Status)
	unblock()
	j := await(t, ten, slow.ID, 3*time.Second)
	require.Equal(t, "delivered", j.last().Status)
	require.Equal(t, 3, j.last().Attempt)
	require.Equal(t, "retrying", j.Events[2].Status)
	require.GreaterOrEqual(t, j.Events[2].RetryMS-j.Events[2].AtMS, int64(90))
	require.EqualValues(t, 1, effects.Load())
	mu.Lock()
	got := append([]string(nil), payloads...)
	mu.Unlock()
	require.Len(t, got, 3)
	require.Equal(t, []string{got[0], got[0], got[0]}, got)
	require.Equal(t, fast.ID, ten.active.Load().ID)
	req.Target = "fatal"
	fatal := h.schedule(t, req, "fatal")
	failed := await(t, ten, fatal.ID, time.Second)
	require.Equal(t, "failed", failed.last().Status)
	require.Equal(t, 1, failed.last().Attempt)
	require.Equal(t, fatal.ID, ten.active.Load().ID)
}

func TestReceiverTransaction(t *testing.T) {
	db, err := bolt.Open(filepath.Join(t.TempDir(), "inbox.db"), 0600, nil)
	require.NoError(t, err)
	defer db.Close()
	key := make([]byte, 32)
	event := CloudEvent{"1.0", EventType, "urn:vipro:dns-shield:alpha", randomKey(), "2026-10-01T00:00:00Z", "application/json", Applied{Version, "protect", randomKey(), randomKey(), false}}
	transact := func(fail bool) error {
		raw := encode(event)
		return Receive(db, key, raw, "sha256="+hex.EncodeToString(mac(key, raw)), func(tx *bolt.Tx, _ CloudEvent) error {
			if fail {
				return errors.New("rollback")
			}
			return nil
		})
	}
	require.ErrorIs(t, Receive(db, key, encode(event), "bad", func(*bolt.Tx, CloudEvent) error { t.Fatal("forged event"); return nil }), ErrInvalid)
	require.EqualError(t, transact(true), "rollback")
	require.NoError(t, transact(false))
	require.NoError(t, transact(true))
	event.Data.Mode = "pause"
	require.ErrorIs(t, transact(false), errConflict)
}

func TestDurableCircuitAndRetryBudget(t *testing.T) {
	var posts, probes atomic.Int32
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" && probes.Add(1) > 1 {
			w.WriteHeader(204)
			return
		}
		if r.Method == "POST" {
			posts.Add(1)
		}
		w.WriteHeader(503)
	}))
	defer up.Close()
	dir, a, _ := setup(t)
	a.Targets = []Target{{"audit", up.URL + "/receive", randomKey()}}
	saveAccounts(t, dir, a)
	s, err := Open(dir)
	require.NoError(t, err)
	ten := s.tenants[0]
	ten.client = up.Client()
	d := ten.targets["audit"]
	ctx := t.Context()
	// Force one transition at a time. A stopped worker leaves the pending
	// delivery and its retry deadline intact for the next process.
	submit := func(ten *tenant, key string) *job {
		req := protect()
		req.Target = "audit"
		j, _, err := ten.submit(key, req)
		require.NoError(t, err)
		_, err = ten.apply(ctx)
		require.NoError(t, err)
		return j
	}
	j := submit(ten, "first")
	_, err = d.step(ctx)
	require.NoError(t, err)
	require.NoError(t, s.Close())
	s = open(t, dir)
	ten = s.tenants[0]
	ten.client = up.Client()
	d = ten.targets["audit"]
	for range 3 {
		current, _, err := ten.watch(j.ID)
		require.NoError(t, err)
		time.Sleep(time.Until(time.UnixMilli(current.last().RetryMS)))
		_, err = d.step(ctx)
		require.NoError(t, err)
	}
	failed := await(t, ten, j.ID, time.Second)
	require.Equal(t, "failed", failed.last().Status)
	require.Equal(t, 4, failed.last().Attempt)
	submit(ten, "next")
	_, err = d.step(ctx)
	require.NoError(t, err)
	submit(ten, "blocked")
	next, err := d.step(ctx)
	require.NoError(t, err)
	require.GreaterOrEqual(t, next-time.Now().UnixMilli(), int64(14000))
	require.EqualValues(t, 5, posts.Load())
	// Advance just the persisted probe deadline to avoid a 30 second sleep.
	for range 2 {
		require.NoError(t, ten.db.Update(func(tx *bolt.Tx) error { return ten.put(tx, meta, d.breakerKey(), breaker{ProbeMS: 1}) }))
		_, err = d.step(ctx)
		require.NoError(t, err)
	}
	require.EqualValues(t, 2, probes.Load())
	require.EqualValues(t, 6, posts.Load())
	var b breaker
	for i := range int64(5) {
		b.record(i * 10_000)
	}
	require.Zero(t, b.ProbeMS)
}

func TestPoolOutageKeepsPendingDelivery(t *testing.T) {
	dir, a, _ := setup(t)
	a.PoolHeartbeat = filepath.Join(dir, "pool")
	a.Targets = []Target{{"report", "https://127.0.0.1:1/notify", randomKey()}}
	saveAccounts(t, dir, a)
	ten := open(t, dir).tenants[0]
	r := protect()
	r.Target = "report"
	j, _, err := ten.submit("later", r)
	require.NoError(t, err)
	_, err = ten.apply(t.Context())
	require.NoError(t, err)
	d := ten.targets["report"]
	next, err := d.step(t.Context())
	require.NoError(t, err)
	require.Greater(t, next, time.Now().UnixMilli())
	require.Equal(t, j.ID, ten.active.Load().ID)
	heartbeat(t, a.PoolHeartbeat, "STARTED", time.Now())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = d.step(ctx)
	require.NoError(t, err)
	pending, _, err := ten.watch(j.ID)
	require.NoError(t, err)
	require.True(t, pending.last().Degraded)
	require.Zero(t, pending.last().Attempt)
	require.False(t, pending.done())
}

func TestDestinationRotationCannotRedirectPendingEvent(t *testing.T) {
	dir, a, _ := setup(t)
	a.Targets = []Target{{"audit", "https://127.0.0.1:1/events", randomKey()}}
	saveAccounts(t, dir, a)
	s, err := Open(dir)
	require.NoError(t, err)
	tenant := s.tenants[0]
	req := protect()
	req.Target = "audit"
	j, _, err := tenant.submit("rotate", req)
	require.NoError(t, err)
	_, err = tenant.apply(t.Context())
	require.NoError(t, err)
	require.NoError(t, s.Close())
	removed := a
	removed.Targets = nil
	saveAccounts(t, dir, removed)
	_, err = Open(dir)
	require.ErrorIs(t, err, errConflict)
	a.Targets[0].URL = "https://127.0.0.1:2/different"
	saveAccounts(t, dir, a)
	tenant = open(t, dir).tenants[0]
	_, err = tenant.targets["audit"].step(t.Context())
	require.NoError(t, err)
	end := await(t, tenant, j.ID, time.Second)
	require.Equal(t, "failed", end.last().Status)
	require.Zero(t, end.last().Attempt)
}
