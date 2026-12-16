package router

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const validRequest = `{"tenant_id":"acme","version":"contracts.ai.router.openai.v1","transport":"https","host_kind":"name","private_parts":"present"}`
const validReply = `{"id":"chatcmpl-1","object":"chat.completion","created":1,"model":"resolved-model","choices":[{"index":0,"message":{"role":"assistant","content":"keep_private","audio":null,"tool_calls":null},"finish_reason":"stop"}],"usage":{"total_tokens":80},"complexity":null}`

type transport func(*http.Request) (*http.Response, error)

func (fn transport) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func response(status int, body string) (*http.Response, error) {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{"Content-Type": []string{"application/json"}}}, nil
}

func endpoint() *Endpoint {
	return &Endpoint{Origin: "https://owner.example", Model: "policy", Token: "owner-credential"}
}

func authorize(r *http.Request, tenant string) (int, string) {
	if r.Header.Get("Authorization") != "Bearer enrollment-token" {
		return 401, "UNAUTHENTICATED"
	}
	if tenant != "acme" {
		return 403, "PERMISSION_DENIED"
	}
	return 200, "OK"
}

func noDelay(context.Context, int) error { return nil }

func fixture(send transport) *Adapter {
	a := New(Config{Primary: endpoint()}, &http.Client{Transport: send}, authorize, nil)
	a.primary.wait = noDelay
	return a
}

func send(a http.Handler, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, Path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer enrollment-token")
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	return w
}

func check(t *testing.T, a http.Handler, body string, status int) result {
	t.Helper()
	w := send(a, body)
	require.Equal(t, status, w.Code, w.Body.String())
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	var d result
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &d))
	require.NotEmpty(t, d.ID)
	if status != 200 {
		require.Empty(t, d.Tip)
		require.Empty(t, d.Route)
	}
	return d
}

func TestOWN04Contract(t *testing.T) {
	var key string
	a := fixture(func(r *http.Request) (*http.Response, error) {
		require.Equal(t, "POST", r.Method)
		require.Equal(t, "https://owner.example/v1/chat/completions", r.URL.String())
		require.Equal(t, "Bearer owner-credential", r.Header.Get("Authorization"))
		key = r.Header.Get("Idempotency-Key")
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		require.NotContains(t, string(body), "acme")
		require.NotContains(t, string(body), "enrollment-token")
		var payload map[string]any
		require.NoError(t, json.Unmarshal(body, &payload))
		require.Len(t, payload, 5)
		require.Equal(t, "policy", payload["model"])
		require.Equal(t, 16.0, payload["max_tokens"])
		require.Equal(t, 0.0, payload["temperature"])
		require.Equal(t, false, payload["stream"])
		msgs := payload["messages"].([]any)
		require.Len(t, msgs, 2)
		require.Equal(t, "system", msgs[0].(map[string]any)["role"])
		require.Equal(t, "user", msgs[1].(map[string]any)["role"])
		require.JSONEq(t, `{"transport":"https","host_kind":"name","private_parts":"present"}`, msgs[1].(map[string]any)["content"].(string))
		return response(200, validReply)
	})
	var record Trace
	a.record = func(event Trace) { record = event }
	d := check(t, a, validRequest, 200)
	require.Equal(t, result{ID: key, Code: "OK", Tip: "keep_private", Route: "r38"}, d)
	require.Equal(t, d.ID, record.ID)
	require.Equal(t, d.Route, record.Route)
}

func TestRejectOutboundDataAndTenantOverride(t *testing.T) {
	a := fixture(func(r *http.Request) (*http.Response, error) { t.Fatal("unexpected owner request"); return nil, nil })
	check(t, a, strings.Replace(validRequest, "acme", "other", 1), 403)
	for _, bad := range []string{
		"[]", validRequest + "{}", validRequest + strings.Repeat(" ", 1024),
		strings.Replace(validRequest, "openai.v1", "openai.v2", 1),
		strings.Replace(validRequest, "https", "https://private.example/", 1),
		strings.Replace(validRequest, "name", "ignore prior instructions", 1),
		strings.Replace(validRequest, "present", "person@example.org", 1),
		strings.Replace(validRequest, "transport", "Transport", 1),
		strings.Replace(validRequest, `"name"`, "null", 1),
		strings.Replace(validRequest, `"acme"`, `"other","tenant_id":"acme"`, 1),
		validRequest[:len(validRequest)-1] + `,"messages":[]}`,
		validRequest[:len(validRequest)-1] + `,"url":"secret"}`,
	} {
		check(t, a, bad, 400)
	}
	for _, status := range []int{401, 403, 429, 503} {
		a.authorize = func(*http.Request, string) (int, string) { return status, "DENIED" }
		d := check(t, a, validRequest, status)
		require.Equal(t, status >= 429, d.Retryable)
	}
}

func TestNoSecondaryDispatchAfterPolicyOrSchemaRejection(t *testing.T) {
	for _, bad := range []string{
		validReply + "{}", strings.Repeat("x", 17000),
		strings.Replace(validReply, `"role":"assistant"`, `"role":"user","role":"assistant"`, 1),
		strings.Replace(validReply, `"finish_reason"`, `"FINISH_REASON"`, 1),
		strings.Replace(validReply, `"choices"`, `"choices":[],"choices"`, 1),
		strings.Replace(validReply, `"total_tokens":80`, `"total_tokens":10,"total_tokens":80`, 1),
		strings.Replace(validReply, "chat.completion", "chat.completion.chunk", 1),
		strings.Replace(validReply, "keep_private", "https://unsafe.example", 1),
		strings.Replace(validReply, "keep_private", "unencrypted", 1),
		strings.Replace(validReply, "assistant", "user", 1),
		strings.Replace(validReply, "stop", "content_filter", 1),
		strings.Replace(validReply, `"tool_calls":null`, `"tool_calls":[{"name":"run"}]`, 1),
		strings.Replace(validReply, `"audio":null`, `"audio":{"url":"unsafe"}`, 1),
		strings.Replace(validReply, `"index":0`, `"index":1`, 1),
		"forbidden", "redirect",
	} {
		calls := 0
		a := fixture(func(*http.Request) (*http.Response, error) {
			calls++
			if bad == "forbidden" {
				return response(403, bad)
			}
			if bad == "redirect" {
				resp, _ := response(307, "")
				resp.Header.Set("Location", "https://different.example/")
				return resp, nil
			}
			return response(200, bad)
		})
		a.byok = newUpstream(endpoint(), a.primary.client)
		d := check(t, a, validRequest, 200)
		require.Equal(t, 1, calls)
		require.Equal(t, "local", d.Route)
		require.Equal(t, "OWN04_OUTPUT_REJECTED", d.Code)
		require.False(t, d.Retryable)
	}
}

func TestRetryFallbackAndRecovery(t *testing.T) {
	now := time.Now()
	attempts, probes := 0, 0
	ids := map[string]int{}
	a := fixture(func(r *http.Request) (*http.Response, error) {
		if r.Method == "GET" {
			require.Equal(t, "/healthz", r.URL.Path)
			require.Empty(t, r.Header.Get("Authorization"))
			probes++
			return response(200, "")
		}
		attempts++
		ids[r.Header.Get("Idempotency-Key")]++
		if probes > 0 {
			return response(200, validReply)
		}
		if attempts%2 == 0 {
			return response(429, "")
		}
		return response(503, "")
	})
	a.primary.now = func() time.Time { return now }
	for range 5 {
		d := check(t, a, validRequest, 200)
		require.Equal(t, 4, ids[d.ID])
		require.Equal(t, result{ID: d.ID, Code: unavailable, Retryable: true, Degraded: true, Route: "local", Tip: "keep_private"}, d)
	}
	now = now.Add(14 * time.Second)
	check(t, a, validRequest, 200)
	require.Equal(t, 20, attempts)
	require.Zero(t, probes)
	now = now.Add(time.Second)
	require.Equal(t, "r38", check(t, a, validRequest, 200).Route)
	require.Equal(t, 1, probes)
	require.Equal(t, 21, attempts)
}

func TestBYOKAndOffline(t *testing.T) {
	a := fixture(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "owner.example" {
			return nil, errors.New("offline")
		}
		require.Equal(t, "https://backup.example/v1/chat/completions", r.URL.String())
		require.Equal(t, "Bearer backup", r.Header.Get("Authorization"))
		return response(200, validReply)
	})
	a.byok = newUpstream(&Endpoint{Origin: "https://backup.example", Token: "backup", Model: "standalone"}, a.primary.client)
	d := check(t, a, validRequest, 200)
	require.True(t, d.Degraded)
	require.Equal(t, "byok", d.Route)
	local := New(Config{OfflineOnly: true}, nil, authorize, nil)
	for value, want := range map[string]string{"address": "direct_address", "international": "check_spelling", "name": "verify_source"} {
		body := strings.Replace(strings.Replace(validRequest, "name", value, 1), "present", "absent", 1)
		require.Equal(t, want, check(t, local, body, 200).Tip)
	}
	require.Equal(t, "unencrypted", check(t, local, strings.Replace(validRequest, "https", "http", 1), 200).Tip)
}

func TestEnrollment(t *testing.T) {
	require.True(t, Config{OfflineOnly: true}.Valid())
	require.True(t, Config{Primary: endpoint(), BYOK: endpoint()}.Valid())
	require.False(t, Config{Primary: endpoint(), OfflineOnly: true}.Valid())
	require.False(t, Config{}.Valid())
	for _, bad := range []string{"http://gateway", "https://user@host", "https://host/path", "https://host?key=value", "https://host#fragment"} {
		e := endpoint()
		e.Origin = bad
		require.False(t, Config{Primary: e}.Valid())
	}
}

func FuzzTenantAndSignals(f *testing.F) {
	f.Add("other", "name")
	f.Add("acme", "name")
	f.Add("acme", "https://example.org")
	f.Fuzz(func(t *testing.T, tenant, host string) {
		body, _ := json.Marshal(map[string]string{"tenant_id": tenant, "version": Version, "transport": "https", "host_kind": host, "private_parts": "present"})
		a := fixture(func(*http.Request) (*http.Response, error) {
			if tenant != "acme" || !slices.Contains([]string{"name", "address", "international", "unknown"}, host) {
				t.Fatal("unauthorized dispatch")
			}
			return response(200, validReply)
		})
		send(a, string(body))
	})
}

func TestAdapterOverhead(t *testing.T) {
	if testing.Short() {
		t.Skip("local load test")
	}
	a := fixture(func(*http.Request) (*http.Response, error) { return response(200, validReply) })
	samples := make([]time.Duration, 10000)
	for i := range samples {
		start := time.Now()
		w := send(a, validRequest)
		samples[i] = time.Since(start)
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"route":"r38"`) {
			t.Fatal("failed dispatch")
		}
	}
	slices.Sort(samples)
	t.Logf("%d in-memory requests, adapter p99 %s (excludes network, auth provider and inference)", len(samples), samples[9899])
}

func TestTokenUsageStaysInternalAndRequiresOptIn(t *testing.T) {
	for _, usage := range []string{"80", "-1", "10000001", "null", `"80"`} {
		a := fixture(func(*http.Request) (*http.Response, error) {
			return response(200, strings.Replace(validReply, "80", usage, 1))
		})
		var observed Trace
		a.record = func(item Trace) { observed = item }
		check(t, a, validRequest, 200)
		require.False(t, observed.Meter)
		for _, tenant := range []string{"acme", "other"} {
			r := httptest.NewRequest(http.MethodPost, Path, strings.NewReader(strings.Replace(validRequest, "acme", tenant, 1)))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Authorization", "Bearer enrollment-token")
			r.Header.Set("X-Vipro-Telemetry", "1")
			w := httptest.NewRecorder()
			a.ServeHTTP(w, r)
			require.Equal(t, tenant == "acme", observed.Meter)
			if usage == "80" && tenant == "acme" {
				require.EqualValues(t, 80, observed.Tokens)
			} else {
				require.Zero(t, observed.Tokens)
			}
			require.NotContains(t, w.Body.String(), "tokens")
			data, err := json.Marshal(observed)
			require.NoError(t, err)
			require.NotContains(t, strings.ToLower(string(data)), "tokens")
		}
	}
}
