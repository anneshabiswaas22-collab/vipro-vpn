package shield

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"
)

func setup(t testing.TB) (string, Account, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "shield")
	require.NoError(t, Provision(dir, netip.MustParseAddrPort("127.0.0.1:18098"), "https://127.0.0.1:1/dns-query", "", ""))
	var accounts []Account
	data, err := os.ReadFile(filepath.Join(dir, "access.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &accounts))
	b, err := os.ReadFile(filepath.Join(dir, "admin.header"))
	require.NoError(t, err)
	return dir, accounts[0], strings.TrimSpace(strings.TrimPrefix(string(b), "Authorization: "))
}

func saveAccounts(t testing.TB, dir string, accounts ...Account) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "access.json"), encode(accounts), 0600))
}

func open(t testing.TB, dir string) *Service {
	t.Helper()
	s, err := Open(dir)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	return s
}

type harness struct {
	*Service
	base     string
	auth     string
	dir      string
	client   *http.Client
	upstream *httptest.Server
}

func launch(t *testing.T, handler http.HandlerFunc, configure func(*Account, string)) harness {
	t.Helper()
	dir, a, auth := setup(t)
	up := httptest.NewTLSServer(handler)
	t.Cleanup(up.Close)
	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: up.Certificate().Raw})
	require.NoError(t, os.WriteFile(filepath.Join(dir, "upstream-ca.crt"), root, 0600))
	a.Resolver = up.URL + "/dns-query"
	if configure != nil {
		configure(&a, up.URL)
	}
	saveAccounts(t, dir, a)
	s := open(t, dir)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "client/client.crt"), filepath.Join(dir, "client/client.key"))
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(s.cert.Leaf)
	c := &http.Client{Timeout: 9 * time.Second, Transport: &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}}}}
	t.Cleanup(func() {
		c.CloseIdleConnections()
		stop()
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(7 * time.Second):
			t.Fatal("listener failed to stop")
		}
	})
	return harness{s, "https://" + ln.Addr().String(), auth, dir, c, up}
}

func (h harness) call(t *testing.T, method, path, body, key string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, h.base+path, strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Authorization", h.auth)
	req.Header.Set("Content-Type", "application/json")
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	res, err := h.client.Do(req)
	require.NoError(t, err)
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	return res.StatusCode, data
}

func protect() Request {
	return Request{Version: Version, Mode: "protect", Ads: []string{"ads.example"}, Trackers: []string{"track.example"}, Allow: []string{"good.ads.example"}}
}

func (h harness) schedule(t *testing.T, r Request, key string) Receipt {
	t.Helper()
	code, data := h.call(t, "POST", Path, string(encode(r)), key)
	require.Equal(t, 202, code, string(data))
	var receipt Receipt
	require.NoError(t, json.Unmarshal(data, &receipt))
	return receipt
}

func await(t *testing.T, tenant *tenant, id string, timeout time.Duration) *job {
	t.Helper()
	end := time.After(timeout)
	for {
		j, ch, err := tenant.watch(id)
		require.NoError(t, err)
		if j.done() {
			return j
		}
		select {
		case <-ch:
		case <-end:
			t.Fatalf("timeout with status %s", j.last().Status)
		}
	}
}

func TestScheduledStateAndStreaming(t *testing.T) {
	h := launch(t, nil, nil)
	r := protect()
	r.AtMS = time.Now().Add(200 * time.Millisecond).UnixMilli()
	first := h.schedule(t, r, "enable")
	require.Len(t, first.Events, 1)
	require.Equal(t, "scheduled", first.Events[0].Status)
	code, events := h.call(t, "GET", Path+"/"+first.ID+"/events", "", "")
	require.Equal(t, 200, code)
	require.Equal(t, 2, bytes.Count(events, []byte("event: "+EventType)))
	require.Contains(t, string(events), `"status":"applied"`)
	require.NotContains(t, string(events), "ads.example")
	j := await(t, h.tenants[0], first.ID, time.Second)
	require.GreaterOrEqual(t, j.last().AtMS, r.AtMS)
	require.Less(t, j.last().AtMS-r.AtMS, int64(1500))
	prev := ""
	for _, e := range j.Events {
		require.Equal(t, prev, e.Previous)
		prev = e.Checksum
		e.Checksum = ""
		require.Equal(t, prev, digest(encode([]any{Version, j.ID, j.DueMS, j.Digest, e})))
	}
	for _, path := range []string{Path + "/active", Path + "/" + j.ID} {
		code, body := h.call(t, "GET", path, "", "")
		require.Equal(t, 200, code)
		require.Contains(t, string(body), j.ID)
		require.NotContains(t, string(body), "track.example")
	}
	code, _ = h.call(t, "POST", Path, string(encode(r)), "enable")
	require.Equal(t, 200, code)
	code, _ = h.call(t, "POST", Path, string(encode(protect())), "enable")
	require.Equal(t, 409, code)
	r.AtMS = time.Now().Add(time.Hour).UnixMilli()
	cancel := h.schedule(t, r, "cancel")
	for range 2 {
		code, body := h.call(t, "DELETE", Path+"/"+cancel.ID, "", "")
		require.Equal(t, 200, code)
		require.Contains(t, string(body), "cancelled")
	}
	code, _ = h.call(t, "DELETE", Path+"/"+j.ID, "", "")
	require.Equal(t, 409, code)
}

func TestConcurrentDedupRestartAndTamper(t *testing.T) {
	dir, _, _ := setup(t)
	s, err := Open(dir)
	require.NoError(t, err)
	tenant := s.tenants[0]
	var accepted atomic.Int32
	var wg sync.WaitGroup
	var ids [32]string
	for i := range ids {
		wg.Go(func() {
			j, fresh, err := tenant.submit("same", protect())
			if err != nil {
				t.Error(err)
				return
			}
			if fresh {
				accepted.Add(1)
			}
			ids[i] = j.ID
		})
	}
	wg.Wait()
	require.EqualValues(t, 1, accepted.Load())
	for _, id := range ids {
		require.Equal(t, ids[0], id)
	}
	require.NoError(t, s.Close())
	s, err = Open(dir)
	require.NoError(t, err)
	tenant = s.tenants[0]
	_, err = tenant.apply(t.Context())
	require.NoError(t, err)
	require.Equal(t, ids[0], tenant.active.Load().ID)
	require.NoError(t, s.Close())
	s, err = Open(dir)
	require.NoError(t, err)
	tenant = s.tenants[0]
	require.True(t, tenant.active.Load().blocks("x.ads.example."))
	j, fresh, err := tenant.submit("same", protect())
	require.NoError(t, err)
	require.False(t, fresh)
	require.Len(t, j.Events, 2)
	require.NoError(t, tenant.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(jobs)
		k := []byte(j.ID)
		raw := bytes.Clone(b.Get(k))
		raw[len(raw)-1] ^= 1
		return b.Put(k, raw)
	}))
	_, _, err = tenant.watch(j.ID)
	require.ErrorIs(t, err, errIntegrity)
	require.NoError(t, s.Close())
	_, err = Open(dir)
	require.ErrorIs(t, err, errIntegrity)
}

// Run explicitly on real storage. Send one scheduled mutation every 6 ms
// for a minute over TLS, including durable webhook delivery and acknowledgments.
func TestSustainedDispatch(t *testing.T) {
	if os.Getenv("VIPRO_SHIELD_LOAD") != "1" {
		t.Skip("opt-in one minute workload")
	}
	const count = 10000
	var mu sync.Mutex
	delivered := map[string]int64{}
	h := launch(t, func(w http.ResponseWriter, r *http.Request) {
		var event CloudEvent
		if json.NewDecoder(r.Body).Decode(&event) != nil {
			w.WriteHeader(400)
			return
		}
		mu.Lock()
		if _, ok := delivered[event.ID]; ok {
			t.Error("duplicate webhook")
		}
		delivered[event.ID] = time.Now().UnixMilli()
		mu.Unlock()
		w.WriteHeader(204)
	}, func(a *Account, up string) {
		a.Targets = []Target{{"audit", up + "/notify", randomKey()}}
	})
	start := time.Now().Add(2 * time.Second)
	ids := make([]string, count)
	for i := range count {
		due := start.Add(time.Duration(i) * 6 * time.Millisecond)
		time.Sleep(time.Until(due.Add(-1500 * time.Millisecond)))
		req := protect()
		req.AtMS = due.UnixMilli()
		req.Target = "audit"
		ids[i] = h.schedule(t, req, strconv.Itoa(i)).ID
	}
	j := await(t, h.tenants[0], ids[count-1], 8*time.Second)
	require.Equal(t, "delivered", j.last().Status)
	mu.Lock()
	defer mu.Unlock()
	require.Len(t, delivered, count)
	lag := make([]int64, count)
	for i, id := range ids {
		lag[i] = delivered[id] - (start.UnixMilli() + int64(i)*6)
		require.GreaterOrEqual(t, lag[i], int64(0))
	}
	slices.Sort(lag)
	t.Logf("%d TLS jobs over one minute, delivery lag p95=%dms max=%dms", count, lag[count*95/100-1], lag[count-1])
	require.Less(t, lag[count-1], int64(1500))
}
