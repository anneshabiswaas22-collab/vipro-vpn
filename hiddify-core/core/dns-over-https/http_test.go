package shield

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func localCall(s *Service, method, path, auth, body string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	for i := 0; i < len(headers); i += 2 {
		r.Header.Add(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	s.handle(w, r)
	return w
}

func TestQueueAccessAndSchema(t *testing.T) {
	require.Equal(t, "/api/v2/vipro_vpn/dns-over-https-ad-tracker-shield", Path)
	require.Equal(t, "com.aether.r28.dns_over_https_ad_tracker_shield.v1", EventType)
	require.Equal(t, "internal.core.v1", Version)
	dir, a, admin := setup(t)
	reader := randomKey()
	a.Reader = digest([]byte(reader))
	saveAccounts(t, dir, a)
	s := open(t, dir)
	ten := s.tenants[0]
	read := "Bearer " + reader
	w := localCall(s, "GET", Path+"/active", read, "")
	require.Equal(t, 404, w.Code)
	j, _, err := ten.submit("control", protect())
	require.NoError(t, err)
	_, err = ten.apply(t.Context())
	require.NoError(t, err)
	id := Path + "/" + j.ID
	valid := string(encode(protect()))
	hdr := []string{"Content-Type", "application/json", "Idempotency-Key", "replay"}
	for _, tc := range []struct {
		code               int
		method, path, auth string
		headers            []string
	}{
		{401, "GET", id, "", nil}, {401, "GET", id, admin, []string{"Authorization", admin}},
		{403, "POST", Path, read, hdr}, {403, "DELETE", id, read, nil},
		{200, "GET", id, read, nil}, {400, "GET", id + "?tenant=other", admin, nil},
		{405, "GET", Path, read, nil}, {405, "PATCH", id, admin, nil}, {405, "POST", Path + "/active", admin, hdr},
		{415, "POST", Path, admin, nil}, {400, "POST", Path, admin, append(hdr, "Idempotency-Key", "second")},
		{404, "GET", Path + "/unknown", admin, nil}, {404, "GET", Path + "/" + randomKey(), admin, nil},
		{404, "DELETE", Path + "/" + randomKey(), admin, nil}, {404, "GET", Path + "/" + randomKey() + "/events", admin, nil},
		{400, "GET", id + "/events", read, []string{"Last-Event-ID", "-1"}},
		{409, "GET", id + "/events", read, []string{"Last-Event-ID", "3"}},
		{204, "GET", id + "/events", read, []string{"Last-Event-ID", "2"}},
	} {
		w := localCall(s, tc.method, tc.path, tc.auth, valid, tc.headers...)
		require.Equal(t, tc.code, w.Code, tc.path)
		if tc.code >= 400 {
			require.NotEmpty(t, w.Header().Get("X-Correlation-ID"))
		}
	}
	w = localCall(s, "GET", id+"/events", read, "", "Last-Event-ID", "1")
	require.Contains(t, w.Body.String(), "applied")
	require.NotContains(t, w.Body.String(), "scheduled")
	for _, fragment := range []string{`"mode":"pause"`, `"tenant":"local"`, `"target":"unknown"`, `"target":"https://example.com"`, `"at_ms":null`, `"at_ms":1`, `"at_ms":-1`, `"at_ms":253402300799999`, `"at_ms":"123"`} {
		body := "{" + fragment + "," + valid[1:]
		require.Equal(t, 400, localCall(s, "POST", Path, admin, body, hdr...).Code, fragment)
	}
	for _, body := range []string{valid + valid, strings.Replace(valid, Version, "internal.core.v2", 1), `{}`, `{"version":"internal.core.v1","mode":"protect"}`} {
		require.Equal(t, 400, localCall(s, "POST", Path, admin, body, hdr...).Code)
	}
	require.Equal(t, 413, localCall(s, "POST", Path, admin, strings.Repeat("x", maxBody+1), hdr...).Code)
	for _, key := range []string{"", "with space", "with,comma", strings.Repeat("a", 129)} {
		_, _, err := ten.submit(key, protect())
		require.ErrorIs(t, err, ErrInvalid)
	}
	ten.config.ExpiresMS = 1
	require.Equal(t, 401, localCall(s, "GET", id, admin, "").Code)
}

func TestCatalogAndDomains(t *testing.T) {
	for _, name := range []string{"com", "co.uk", "a..example", "192.0.2.2", "*.example", "track.example", "https://x.example", strings.Repeat("z", 64) + ".example"} {
		r := protect()
		r.Ads = []string{name}
		require.ErrorIs(t, r.normalize(), ErrInvalid, name)
	}
	r := protect()
	r.Ads = []string{"BÜCHER.example.", "ADS.example."}
	require.NoError(t, r.normalize())
	require.Equal(t, []string{"ads.example", "xn--bcher-kva.example"}, r.Ads)
	dir, a, _ := setup(t)
	require.Error(t, Provision(dir, netip.AddrPort{}, "", "", ""))
	for _, mutate := range []func(*Account){
		func(a *Account) { a.Tenant = "../x" },
		func(a *Account) { a.Resolver = "https://resolver.example/dns-query" },
		func(a *Account) { a.Resolver = "https://192.0.2.1/dns-query?x=secret" },
		func(a *Account) { a.PoolHeartbeat = "../pool" },
		func(a *Account) { a.MixedProxy = "192.0.2.1:1080" },
		func(a *Account) { a.Reader = a.Admin },
		func(a *Account) { a.Targets = []Target{{"reports", "http://localhost/reports", randomKey()}} },
	} {
		b := a
		mutate(&b)
		saveAccounts(t, dir, b)
		_, err := Open(dir)
		require.ErrorIs(t, err, ErrInvalid)
	}
	saveAccounts(t, dir, a, a)
	_, err := Open(dir)
	require.ErrorIs(t, err, ErrInvalid)
	a.MixedProxy = "127.0.0.1:1080"
	saveAccounts(t, dir, a)
	s, err := Open(dir)
	require.NoError(t, err)
	tr := s.tenants[0].client.Transport.(*http.Transport)
	proxy, err := tr.Proxy(nil)
	require.NoError(t, err)
	require.Equal(t, "socks5://"+a.MixedProxy, proxy.String())
	require.NoError(t, s.Close())
	require.NoError(t, os.Chmod(filepath.Join(dir, "access.json"), 0644))
	_, err = Open(dir)
	require.ErrorIs(t, err, ErrInvalid)
}

func FuzzTenantIsolation(f *testing.F) {
	dir, a, admin := setup(f)
	token := randomKey()
	b := a
	b.Tenant = "other"
	b.Admin = digest([]byte(token))
	b.StateKey = randomKey()
	b.ClientCert = randomKey()
	saveAccounts(f, dir, a, b)
	s := open(f, dir)
	j, _, err := s.tenants[0].submit("key", protect())
	require.NoError(f, err)
	other, _, err := s.tenants[1].submit("key", protect())
	require.NoError(f, err)
	require.NotEqual(f, j.ID, other.ID)
	f.Add(admin)
	f.Add("../local")
	f.Add("local")
	f.Add("x\x00y")
	f.Fuzz(func(t *testing.T, input string) {
		auth := "Bearer " + token
		path := Path + "/" + j.ID
		for _, route := range []struct{ method, suffix string }{{"GET", ""}, {"DELETE", ""}, {"GET", "/events"}} {
			w := localCall(s, route.method, path+route.suffix, auth, "", "X-Tenant-Id", input)
			require.Equal(t, 404, w.Code)
			require.NotContains(t, w.Body.String(), j.Digest)
		}
		require.Equal(t, 401, localCall(s, "GET", path, auth, "", "Authorization", input).Code)
		data := `{"tenant":` + strconv.Quote(input) + "," + string(encode(protect()))[1:]
		w := localCall(s, "POST", Path, auth, data, "Content-Type", "application/json", "Idempotency-Key", "cross")
		require.Contains(t, []int{400, 413}, w.Code)
	})
}
