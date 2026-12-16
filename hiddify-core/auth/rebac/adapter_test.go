package rebac

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hiddify/hiddify-core/auth/rebac/contract"
	"github.com/stretchr/testify/require"
)

func hash(text string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(text))) }

func local(role string) (Config, string) {
	token := rand.Text()
	return Config{Port: 9149, Tenant: "acme", Local: &LocalConfig{TokenSHA256: hash(token), Role: role}}, token
}

func query(action string) request {
	q := request{Version: contract.Version, Tenant: "acme", Action: action}
	if action == contract.Run {
		q.TagHash = hash("proxy")
	}
	return q
}

func send(h http.Handler, body, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, contract.Path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func ask(t *testing.T, h http.Handler, q request, token string, want int) decision {
	t.Helper()
	b, err := json.Marshal(q)
	require.NoError(t, err)
	w := send(h, string(b), token)
	require.Equal(t, want, w.Code, w.Body.String())
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	var d decision
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &d))
	require.NotEmpty(t, d.ID)
	require.Equal(t, want == 200, d.Allowed)
	if want != 200 {
		require.Empty(t, d.Ticket)
	}
	return d
}

func consume(a *adapter, token, tenant, tag string) int {
	req := httptest.NewRequest(http.MethodPost, contract.Path+"/consume", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-Vipro-Tenant", tenant)
	req.Header.Set("X-Vipro-Tag-SHA256", hash(tag))
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)
	return w.Code
}

func TestStrictOWN19(t *testing.T) {
	c, token := local("reader")
	a := newAdapter(c)
	read := query(contract.Read)
	ask(t, a, read, token, 200)
	ask(t, a, read, "", 401)
	ask(t, a, read, "bogus", 401)
	ask(t, a, query(contract.Run), token, 403)
	wrong := read
	wrong.Tenant = "other"
	ask(t, a, wrong, token, 403)
	read.ZedToken = "token"
	ask(t, a, read, token, 403)
	b, _ := json.Marshal(query(contract.Read))
	s := string(b)
	for _, bad := range []string{"[]", "{", s + "{}", s[:len(s)-1], strings.Replace(s, ".v1", ".v2", 1),
		strings.Replace(s, "view_health", "write", 1), strings.Replace(s, "view_health", "run_checks", 1),
		strings.Replace(s, "tenant_id", "Tenant_id", 1), strings.Replace(s, "\"acme\"", "null", 1),
		s[:len(s)-1] + `,"subject":"other"}`, s[:len(s)-1] + `,"tenant_id":"acme"}`,
		s[:len(s)-1] + `,"tag_sha256":"bad"}`, s + strings.Repeat(" ", 8200)} {
		require.Equal(t, 400, send(a, bad, token).Code, bad)
	}
	for _, path := range []string{contract.Path + "?tenant=bad", "/", contract.Path} {
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		require.GreaterOrEqual(t, w.Code, 400)
	}
}

func TestTicketsScopeExpiryAndAtomicConsume(t *testing.T) {
	c, token := local("operator")
	a := newAdapter(c)
	now := time.Now()
	a.now = func() time.Time { return now }
	issue := func() string { return ask(t, a, query(contract.Run), token, 200).Ticket }
	require.Equal(t, 403, consume(a, issue(), "other", "proxy"))
	ticket := issue()
	require.Equal(t, 403, consume(a, ticket, "acme", "changed"))
	require.Equal(t, 403, consume(a, ticket, "acme", "proxy"))
	expired := issue()
	_ = issue()
	now = now.Add(10 * time.Second)
	require.Equal(t, 403, consume(a, expired, "acme", "proxy"))
	ticket = issue()
	require.Len(t, a.tickets, 1)
	var wg sync.WaitGroup
	var accepted atomic.Int32
	for range 64 {
		wg.Go(func() {
			if consume(a, ticket, "acme", "proxy") == 204 {
				accepted.Add(1)
			}
		})
	}
	wg.Wait()
	require.Equal(t, int32(1), accepted.Load())
}

func TestLimiterAndJitter(t *testing.T) {
	c, token := local("reader")
	a := newAdapter(c)
	now := time.Now()
	a.now = func() time.Time { return now }
	q := query(contract.Read)
	for range 20 {
		ask(t, a, q, token, 200)
	}
	require.True(t, ask(t, a, q, token, 429).Retryable)
	a.limits.failed(now)
	now = now.Add(100 * time.Millisecond)
	ask(t, a, q, token, 429)
	now = now.Add(100 * time.Millisecond)
	ask(t, a, q, token, 200)
	a.gate <- struct{}{}
	ask(t, a, q, token, 429)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, jitter(ctx, 0), context.Canceled)
	require.NoError(t, jitter(t.Context(), 0))
}

func FuzzTenantIsolation(f *testing.F) {
	f.Add("other", "run_checks", true)
	f.Add("acme", "view_health", false)
	f.Add("acme", "run_checks", true)
	f.Fuzz(func(t *testing.T, tenant, action string, valid bool) {
		c, token := local("reader")
		if !valid {
			token = rand.Text()
		}
		q := query(action)
		q.Tenant = tenant
		data, _ := json.Marshal(q)
		w := send(newAdapter(c), string(data), token)
		if w.Code == 200 && (!valid || tenant != "acme" || action != contract.Read) {
			t.Fatalf("unexpected grant for tenant %q action %q", tenant, action)
		}
	})
}

func BenchmarkLocalCheck(b *testing.B) {
	c, token := local("reader")
	a := newAdapter(c)
	now := time.Now()
	a.now = func() time.Time { return now }
	q, _ := json.Marshal(query(contract.Read))
	for b.Loop() {
		now = now.Add(100 * time.Millisecond)
		if w := send(a, string(q), token); w.Code != 200 {
			b.Fatal(strconv.Itoa(w.Code))
		}
	}
}

func TestAmbiguousTicketBindingIsDenied(t *testing.T) {
	for _, name := range []string{"X-Vipro-Tenant", "X-Vipro-Tag-SHA256"} {
		c, token := local("operator")
		a := newAdapter(c)
		key := ask(t, a, query(contract.Run), token, 200).Ticket
		req := httptest.NewRequest(http.MethodPost, contract.Path+"/consume", nil)
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("X-Vipro-Tenant", "acme")
		req.Header.Set("X-Vipro-Tag-SHA256", hash("proxy"))
		req.Header.Add(name, "other")
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		require.Equal(t, http.StatusForbidden, w.Code)
		require.Equal(t, http.StatusForbidden, consume(a, key, "acme", "proxy"))
	}
}
