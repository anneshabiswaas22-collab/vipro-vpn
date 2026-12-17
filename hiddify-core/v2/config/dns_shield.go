package config

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

// The existing Flutter DNS preferences opt in together. Profiles cannot
// supply a private key path or redirect the client to a different endpoint.
func setShieldDNS(options *option.Options, opt *HiddifyOptions) error {
	if opt.RemoteDnsAddress != "shield://local" || opt.DirectDnsAddress != "shield://local" || opt.EnableFakeDNS {
		return errors.New("set both DNS addresses to shield://local and disable fake DNS")
	}
	dir := os.Getenv("VIPRO_DNS_SHIELD_DIR")
	info, err := os.Lstat(dir)
	if !filepath.IsAbs(dir) || err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("VIPRO_DNS_SHIELD_DIR must name a private client directory")
	}
	for _, name := range []string{"address", "server.crt", "client.crt", "client.key"} {
		file, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || !file.Mode().IsRegular() || file.Mode().Perm()&0077 != 0 || file.Size() == 0 || file.Size() > 65536 {
			return errors.New("DNS shield needs a private " + name + " file")
		}
	}
	raw, readErr := os.ReadFile(filepath.Join(dir, "address"))
	addr, err := netip.ParseAddrPort(strings.TrimSpace(string(raw)))
	if err != nil || readErr != nil || !addr.Addr().IsLoopback() || addr.Port() == 0 || addr.Addr().Zone() != "" {
		return errors.New("invalid loopback DNS shield address")
	}
	// Keep the tags used by the builder and app rules. Disable caching so
	// a new policy also applies to a previously allowed name immediately.
	dns := &option.DNSOptions{}
	dns.Final = DNSMultiRemoteTag
	dns.DisableCache = true
	for _, tag := range []string{DNSMultiRemoteTag, DNSMultiDirectTag, DNSRemoteNoWarpTag} {
		server := &option.RemoteHTTPSDNSServerOptions{}
		server.Server = addr.Addr().String()
		server.ServerPort = addr.Port()
		server.Path = "/dns-query"
		server.TLS = &option.OutboundTLSOptions{
			Enabled: true, MinVersion: "1.3",
			CertificatePath:       filepath.Join(dir, "server.crt"),
			ClientCertificatePath: filepath.Join(dir, "client.crt"),
			ClientKeyPath:         filepath.Join(dir, "client.key"),
		}
		dns.Servers = append(dns.Servers, option.DNSServerOptions{Type: C.DNSTypeHTTPS, Tag: tag, Options: server})
	}
	options.DNS = dns
	return nil
}
