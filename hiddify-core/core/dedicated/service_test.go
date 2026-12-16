package dedicated

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConcurrentReplaysOneSignedWebhook(t *testing.T) {
	type delivery struct {
		body                []byte
		signature, id, path string
	}
	var mu sync.Mutex
	var seen []delivery
	socket := localReceiver(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, delivery{b, r.Header.Get("X-Vipro-Signature"), r.Header.Get("X-Vipro-Delivery"), r.URL.Path})
		w.WriteHeader(204)
	})
	grants := accounts()
	grants[0].Socket = socket
	grants[0].Secret = strings.Repeat("12", 32)
	dir := setupDir(t, grants)
	s, err := Open(dir, "")
	require.NoError(t, err)
	var accepted atomic.Int32
	var wg sync.WaitGroup
	var locations [32]string
	body := string(encode(report("READY")))
	for i := range locations {
		wg.Go(func() {
			resp := post(s, writer, "retry", body)
			if resp.Code == 202 {
				accepted.Add(1)
			}
			locations[i] = resp.Header().Get("Location")
		})
	}
	wg.Wait()
	s.wg.Wait()
	require.EqualValues(t, 1, accepted.Load())
	for _, location := range locations {
		require.NotEmpty(t, location)
		require.Equal(t, locations[0], location)
	}
	status := call(s, "GET", locations[0], reader, "")
	require.Contains(t, status.Body.String(), `"webhook":"delivered"`)
	require.NoError(t, s.Close())
	s = openTest(t, dir, "")
	require.Equal(t, 200, post(s, writer, "retry", body).Code)
	require.Equal(t, 202, post(s, other, "retry", body).Code)
	s.wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	require.Len(t, seen, 1)
	d := seen[0]
	key, err := hex.DecodeString(grants[0].Secret)
	require.NoError(t, err)
	mac := hmac.New(sha256.New, key)
	mac.Write(d.body)
	require.Equal(t, "sha256="+hex.EncodeToString(mac.Sum(nil)), d.signature)
	require.Equal(t, "/events", d.path)
	require.Equal(t, locations[0], Path+"/"+d.id)
	var event Event
	require.NoError(t, json.Unmarshal(d.body, &event))
	require.Equal(t, "completed", event.Status)
	require.Equal(t, d.id, event.ID)
	require.NotContains(t, string(d.body), writer)
	require.NotContains(t, string(d.body), grants[0].Secret)
}

func TestCrashRecoveryDoesNotRepeatInference(t *testing.T) {
	grants := accounts()
	grants[0].Socket = localReceiver(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(400) })
	grants[0].Secret = strings.Repeat("6", 64)
	dir := setupDir(t, grants)
	before, err := Open(dir, "")
	require.NoError(t, err)
	var keys []jobKey
	for n := 1; n <= 3; n++ {
		k := jobKey{"red", digest([]byte{byte(n)})}
		keys = append(keys, k)
		r := record{Input: report("READY"), Webhook: "pending"}
		r.appendEvent(k.id, nil)
		if n >= 2 {
			r.appendEvent(k.id, nil)
		}
		if n == 3 {
			result := analyze(t.Context(), r.Input, nil)
			r.appendEvent(k.id, &result)
		}
		require.NoError(t, before.save(k, r))
	}
	require.NoError(t, before.Close())
	var calls atomic.Int32
	model := localReceiver(t, func(w http.ResponseWriter, _ *http.Request) { calls.Add(1) })
	s := openTest(t, dir, model)
	s.wg.Wait()
	require.Zero(t, calls.Load())
	for i, k := range keys {
		r, err := s.get(k)
		require.NoError(t, err)
		require.True(t, r.valid(k.id))
		require.Equal(t, "completed", r.last().Status)
		require.Equal(t, "failed", r.Webhook)
		if i < 2 {
			require.Equal(t, "interrupted", r.last().Result.FallbackReason)
		} else {
			require.Equal(t, "local_only", r.last().Result.FallbackReason)
		}
	}
}

func TestCorruptionFailsClosed(t *testing.T) {
	dir := setupDir(t, accounts())
	s := openTest(t, dir, "")
	r, _, err := s.submit("red", "key", report("READY"))
	require.NoError(t, err)
	s.wg.Wait()
	k := jobKey{"red", r.last().ID}
	saved, err := s.get(k)
	require.NoError(t, err)
	saved.Events[1].Previous = "forged"
	require.NoError(t, s.save(k, saved))
	_, err = s.get(k)
	require.ErrorIs(t, err, errStore)
	require.Equal(t, 503, post(s, writer, "key", string(encode(report("READY")))).Code)
	for _, bad := range [][]byte{{1}, make([]byte, 100)} {
		require.NoError(t, s.db.Put([]byte("report/"+k.name()), bad, nil))
		w := call(s, "GET", Path+"/"+k.id, reader, "")
		require.Equal(t, 503, w.Code)
		require.Equal(t, "1", w.Header().Get("Retry-After"))
		require.Contains(t, w.Body.String(), "OWN28_PROVIDER_UNAVAILABLE")
	}
}

func TestFailureBudgetIsPerTenant(t *testing.T) {
	_, source := summarize(report("READY"))
	socket := localReceiver(t, func(w http.ResponseWriter, _ *http.Request) { w.Write(modelReply(source)) })
	s := openTest(t, setupDir(t, accounts()), socket)
	for range 5 {
		s.models["red"].failed()
	}
	for tenant, method := range map[string]string{"red": "local", "blue": "r38"} {
		job, _, err := s.submit(tenant, "same", report("READY"))
		require.NoError(t, err)
		s.wg.Wait()
		saved, err := s.get(jobKey{tenant, job.last().ID})
		require.NoError(t, err)
		require.Equal(t, method, saved.last().Result.Method)
	}
}

func TestPerTenantCapacity(t *testing.T) {
	s := openTest(t, setupDir(t, accounts()), "")
	for i := range maxPerTenant {
		s.running[jobKey{"red", fmt.Sprint(i)}] = make(chan struct{})
	}
	body := string(encode(report("READY")))
	require.Equal(t, 429, post(s, writer, "full", body).Code)
	require.Equal(t, 202, post(s, other, "full", body).Code)
}

func TestAccessCatalog(t *testing.T) {
	_, err := Open("", "")
	require.Error(t, err)
	a := accounts()[0]
	duplicate := accounts()
	duplicate[1].Reader = a.Writer
	for _, grants := range [][]account{
		nil, {a, a}, duplicate,
		{{Tenant: "../red", Writer: a.Writer}},
		{{Tenant: "red", Writer: "plaintext"}},
		{{Tenant: "red", Writer: a.Writer, Socket: "relative", Secret: strings.Repeat("d", 64)}},
		{{Tenant: "red", Writer: a.Writer, Socket: "relative"}},
	} {
		_, err := Open(setupDir(t, grants), "")
		require.Error(t, err)
	}
	dir := setupDir(t, accounts())
	_, err = Open(dir, "http://example.invalid")
	require.Error(t, err)
	path := filepath.Join(dir, "access.json")
	require.NoError(t, os.Chmod(path, 0644))
	_, err = Open(dir, "")
	require.Error(t, err)
	require.NoError(t, os.Chmod(path, 0600))
	require.NoError(t, os.Rename(path, path+".other"))
	require.NoError(t, os.Symlink(path+".other", path))
	_, err = Open(dir, "")
	require.Error(t, err)
	require.NoError(t, os.Chmod(dir, 0755))
	_, err = Open(dir, "")
	require.Error(t, err)
}
