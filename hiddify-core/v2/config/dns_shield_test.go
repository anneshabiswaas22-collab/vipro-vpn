package config

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	shield "github.com/hiddify/hiddify-core/core/dns-over-https"
	"github.com/miekg/dns"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/experimental/libbox"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

// Use the Flutter-facing settings, validate the complete config and make
// an actual DNS exchange with each generated sing-box HTTPS transport.
func TestDNSShieldAppToResolver(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	dir := filepath.Join(t.TempDir(), "shield")
	addr := ln.Addr().(*net.TCPAddr).AddrPort()
	require.NoError(t, shield.Provision(dir, addr, "https://127.0.0.1:1/dns-query", "", ""))
	t.Setenv("VIPRO_DNS_SHIELD_DIR", filepath.Join(dir, "client"))
	s, err := shield.Open(dir)
	require.NoError(t, err)
	defer s.Close()
	ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	defer func() { stop(); require.NoError(t, <-done) }()
	header, err := os.ReadFile(filepath.Join(dir, "admin.header"))
	require.NoError(t, err)
	cert, err := os.ReadFile(filepath.Join(dir, "server.crt"))
	require.NoError(t, err)
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(cert))
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	defer client.CloseIdleConnections()
	url := "https://" + addr.String() + shield.Path
	call := func(method, path string, body []byte) []byte {
		req, err := http.NewRequestWithContext(ctx, method, url+path, bytes.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Authorization", strings.TrimSpace(strings.TrimPrefix(string(header), "Authorization: ")))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", "enable")
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Contains(t, []int{200, 202}, resp.StatusCode, string(data))
		return data
	}
	var job shield.Receipt
	require.NoError(t, json.Unmarshal(call("POST", "", []byte(`{"version":"internal.core.v1","mode":"protect","ads":["ads.example"]}`)), &job))
	require.Contains(t, string(call("GET", "/"+job.ID+"/events", nil)), `"status":"applied"`)
	opts := buildChainConfig(t, `{"remote-dns-address":"shield://local","direct-dns-address":"shield://local","enable-fake-dns":false}`)
	require.True(t, opts.DNS.DisableCache)
	require.Equal(t, DNSMultiRemoteTag, opts.DNS.Final)
	var tags []string
	for _, server := range opts.DNS.Servers {
		tags = append(tags, server.Tag)
		require.Equal(t, C.DNSTypeHTTPS, server.Type)
		https := server.Options.(*option.RemoteHTTPSDNSServerOptions)
		require.Empty(t, https.Detour)
		require.False(t, https.TLS.Insecure)
		require.Empty(t, https.TLS.ClientKey)
		tr, err := transport.NewHTTPS(libbox.BaseContext(nil), log.NewNOPFactory().Logger(), server.Tag, *https)
		require.NoError(t, err)
		msg, err := tr.Exchange(ctx, new(dns.Msg).SetQuestion("sub.ads.example.", dns.TypeAAAA))
		require.NoError(t, err)
		require.Equal(t, dns.RcodeRefused, msg.Rcode)
		tr.(*transport.HTTPSTransport).CloseIdleConnections()
	}
	require.ElementsMatch(t, []string{DNSMultiRemoteTag, DNSMultiDirectTag, DNSRemoteNoWarpTag}, tags)
}

func TestShieldRejectsPartialSettingsAndUnsafeClient(t *testing.T) {
	opts := DefaultHiddifyOptions()
	opts.RemoteDnsAddress = "shield://local"
	var out option.Options
	require.Error(t, setDns(&out, opts, nil))
	opts.DirectDnsAddress = opts.RemoteDnsAddress
	opts.EnableFakeDNS = true
	require.Error(t, setDns(&out, opts, nil))
	opts.EnableFakeDNS = false
	t.Setenv("VIPRO_DNS_SHIELD_DIR", "")
	require.Error(t, setDns(&out, opts, nil))
	dir := filepath.Join(t.TempDir(), "test")
	require.NoError(t, shield.Provision(dir, netip.MustParseAddrPort("[::1]:10001"), "https://127.0.0.1/dns-query", "", ""))
	client := filepath.Join(dir, "client")
	t.Setenv("VIPRO_DNS_SHIELD_DIR", client)
	require.NoError(t, setDns(&out, opts, nil))
	require.NoError(t, os.WriteFile(filepath.Join(client, "address"), []byte("192.0.2.1:443"), 0600))
	require.Error(t, setDns(&out, opts, nil))
	require.NoError(t, os.Chmod(filepath.Join(client, "client.key"), 0644))
	require.Error(t, setDns(&out, opts, nil))
}
