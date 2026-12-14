package shield

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func question(name string) *dns.Msg {
	q := new(dns.Msg).SetQuestion(name, dns.TypeA)
	q.Id = 123
	q.SetEdns0(4096, true)
	q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.IPv4(192, 0, 2, 0)}}
	return q
}

func (h harness) resolve(t *testing.T, name string, get bool) *dns.Msg {
	t.Helper()
	raw, err := question(name).Pack()
	require.NoError(t, err)
	var res *http.Response
	if get {
		res, err = h.client.Get(h.base + "/dns-query?dns=" + base64.RawURLEncoding.EncodeToString(raw))
	} else {
		res, err = h.client.Post(h.base+"/dns-query", "application/dns-message", bytes.NewReader(raw))
	}
	require.NoError(t, err)
	defer res.Body.Close()
	require.Equal(t, http.StatusOK, res.StatusCode)
	require.Equal(t, "application/dns-message", res.Header.Get("Content-Type"))
	require.Equal(t, "no-store", res.Header.Get("Cache-Control"))
	wire, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	var msg dns.Msg
	require.NoError(t, msg.Unpack(wire))
	require.EqualValues(t, 123, msg.Id)
	return &msg
}

func heartbeat(t *testing.T, path, state string, seen time.Time) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, encode(map[string]string{"core_state": state, "seen_at": seen.UTC().Format(time.RFC3339)}), 0600))
}

func TestWireDNSAndOfflinePolicy(t *testing.T) {
	var upstream atomic.Int32
	pool := filepath.Join(t.TempDir(), "runningOLD.json")
	h := launch(t, func(w http.ResponseWriter, r *http.Request) {
		upstream.Add(1)
		var q dns.Msg
		raw, err := io.ReadAll(r.Body)
		if err != nil || q.Unpack(raw) != nil || q.Id != 0 || q.IsEdns0() == nil || !q.IsEdns0().Do() ||
			len(q.IsEdns0().Option) != 0 || r.Method != "POST" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected upstream metadata")
			w.WriteHeader(400)
			return
		}
		msg := new(dns.Msg).SetReply(&q)
		name := q.Question[0].Name
		switch name {
		case "alias.example.":
			msg.Answer = []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET}, Target: "tag.track.example."}}
		case "mismatch.example.":
			msg.Id = 12
		case "down.example.":
			w.WriteHeader(503)
			return
		case "redirect.example.":
			http.Redirect(w, r, "/wrong", 307)
			return
		default:
			msg.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.IPv4(192, 0, 2, 1)}}
		}
		data, _ := msg.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(data)
	}, func(a *Account, _ string) { a.PoolHeartbeat = pool })
	ten := h.tenants[0]
	require.Equal(t, dns.RcodeServerFailure, h.resolve(t, "normal.example.", false).Rcode)
	start := time.Now()
	r := h.schedule(t, protect(), "offline")
	j := await(t, ten, r.ID, time.Second)
	require.True(t, j.last().Degraded)
	require.Equal(t, dns.RcodeRefused, h.resolve(t, "X.Ads.example.", true).Rcode)
	require.Equal(t, dns.RcodeServerFailure, h.resolve(t, "notads.example.", false).Rcode)
	elapsed := time.Since(start)
	t.Logf("offline activation and two authenticated DNS requests %v", elapsed)
	require.Less(t, elapsed, 500*time.Millisecond)
	require.Zero(t, upstream.Load())
	heartbeat(t, pool, "STARTED", time.Now().Add(-40*time.Second))
	require.True(t, ten.degraded())
	heartbeat(t, pool, "NO_AVAILABLE_PROXIES", time.Now())
	require.True(t, ten.degraded())
	heartbeat(t, pool, "STARTED", time.Now())
	require.False(t, ten.degraded())
	for _, host := range []string{"ads.example.", "track.example.", "stats.track.example."} {
		require.Equal(t, dns.RcodeRefused, h.resolve(t, host, false).Rcode)
	}
	require.Zero(t, upstream.Load())
	for _, host := range []string{"good.ads.example.", "sub.good.ads.example.", "notads.example."} {
		msg := h.resolve(t, host, true)
		require.Equal(t, dns.RcodeSuccess, msg.Rcode)
		require.Len(t, msg.Answer, 1)
	}
	alias := h.resolve(t, "alias.example.", false)
	require.Equal(t, dns.RcodeRefused, alias.Rcode)
	require.Empty(t, alias.Answer)
	for _, host := range []string{"mismatch.example.", "down.example.", "redirect.example."} {
		require.Equal(t, dns.RcodeServerFailure, h.resolve(t, host, false).Rcode)
	}
	require.EqualValues(t, 7, upstream.Load())
	pause := h.schedule(t, Request{Version: Version, Mode: "pause"}, "pause")
	await(t, ten, pause.ID, time.Second)
	require.Equal(t, dns.RcodeSuccess, h.resolve(t, "ads.example.", false).Rcode)
}

func TestRejectMalformedDNS(t *testing.T) {
	h := launch(t, nil, nil)
	cert := h.client.Transport.(*http.Transport).TLSClientConfig.Certificates[0].Leaf
	// Exercise the HTTP handler directly to vary TLS state and invalid wire input.
	check := func(method, path, typ string, data []byte, withCert bool, code int) {
		t.Helper()
		req := httptest.NewRequest(method, path, bytes.NewReader(data))
		req.Header.Set("Content-Type", typ)
		req.Header.Set("Authorization", h.auth)
		if withCert {
			req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
		}
		w := httptest.NewRecorder()
		h.handle(w, req)
		require.Equal(t, code, w.Code)
	}
	check("GET", "/dns-query", "", nil, false, 401)
	check("POST", "/dns-query", "application/json", nil, true, 415)
	check("GET", "/dns-query?dns=a&dns=b", "", nil, true, 400)
	check("DELETE", "/dns-query", "", nil, true, 405)
	check("POST", "/dns-query", "application/dns-message", []byte(strings.Repeat("a", 65536)), true, 400)
	q := question("a.example.")
	q.Question = append(q.Question, q.Question[0])
	raw, err := q.Pack()
	require.NoError(t, err)
	check("POST", "/dns-query", "application/dns-message", raw, true, 400)
	certCopy := *cert
	certCopy.Raw = []byte("unknown")
	cert = &certCopy
	check("GET", "/dns-query", "", nil, true, 403)
}

func TestAliases(t *testing.T) {
	p := compile("example", protect())
	for _, rr := range []dns.RR{
		&dns.DNAME{Target: "ads.example."},
		&dns.SVCB{Target: "track.example."},
		&dns.HTTPS{SVCB: dns.SVCB{Target: "track.example."}},
	} {
		require.True(t, p.blockedAnswer(&dns.Msg{Answer: []dns.RR{rr}}))
	}
}
