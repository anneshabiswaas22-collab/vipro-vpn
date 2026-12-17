package shield

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/sync/errgroup"
)

// Only the operator can set destinations, certificates or tenant identities.
type Account struct {
	Tenant        string   `json:"tenant"`
	StateKey      string   `json:"state_key"`
	Admin         string   `json:"admin_sha256"`
	Reader        string   `json:"reader_sha256,omitempty"`
	ExpiresMS     int64    `json:"expires_ms"`
	ClientCert    string   `json:"client_cert_sha256"`
	Resolver      string   `json:"resolver"`
	PoolHeartbeat string   `json:"pool_heartbeat,omitempty"`
	MixedProxy    string   `json:"mixed_proxy,omitempty"`
	Targets       []Target `json:"targets,omitempty"`
}

type Target struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	Key  string `json:"key"`
}

func endpoint(raw string, resolver bool) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return false
	}
	if resolver {
		ip, err := netip.ParseAddr(u.Hostname())
		if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() || u.Path == "" {
			return false
		}
	}
	return true
}

func (a Account) validate() error {
	if !identifier.MatchString(a.Tenant) || !hexID.MatchString(a.StateKey) || !hexID.MatchString(a.Admin) ||
		!hexID.MatchString(a.ClientCert) || a.Reader != "" && !hexID.MatchString(a.Reader) ||
		a.ExpiresMS <= 0 || !endpoint(a.Resolver, true) || len(a.Targets) > 8 {
		return ErrInvalid
	}
	if a.PoolHeartbeat != "" && !filepath.IsAbs(a.PoolHeartbeat) {
		return ErrInvalid
	}
	if a.MixedProxy != "" {
		addr, err := netip.ParseAddrPort(a.MixedProxy)
		if err != nil || addr.Port() == 0 || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" {
			return ErrInvalid
		}
	}
	names := map[string]bool{}
	for _, d := range a.Targets {
		if !identifier.MatchString(d.Name) || names[d.Name] || !endpoint(d.URL, false) || !hexID.MatchString(d.Key) || d.Key == a.StateKey {
			return ErrInvalid
		}
		names[d.Name] = true
	}
	return nil
}

// A missing, outdated or malformed heartbeat fails closed. Read the core's
// atomic snapshot rather than probing the network from the policy worker.
func (t *tenant) degraded() bool {
	path := t.config.PoolHeartbeat
	if path == "" {
		return false
	}
	var record struct {
		State string `json:"core_state"`
		Seen  string `json:"seen_at"`
	}
	raw, err := readFile(path, 8192, false)
	if err != nil || json.Unmarshal(raw, &record) != nil || record.State != "STARTED" {
		return true
	}
	when, err := time.Parse(time.RFC3339, record.Seen)
	age := time.Since(when)
	return err != nil || age < 0 || age > 30*time.Second
}

func readFile(path string, limit int64, private bool) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || private && fi.Mode().Perm()&0077 != 0 {
		return nil, ErrInvalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, ErrInvalid
	}
	return b, nil
}

func client(a Account, roots *x509.CertPool) *http.Client {
	tr := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: 1500 * time.Millisecond}).DialContext,
		TLSHandshakeTimeout: 1500 * time.Millisecond, IdleConnTimeout: 30 * time.Second,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		ForceAttemptHTTP2: true, DisableCompression: true, MaxConnsPerHost: 32,
	}
	if a.MixedProxy != "" {
		tr.Proxy = http.ProxyURL(&url.URL{Scheme: "socks5", Host: a.MixedProxy})
	}
	return &http.Client{Transport: tr, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

type principal struct {
	t     *tenant
	write bool
}

type Service struct {
	tenants []*tenant
	api     map[string]principal
	certs   map[string]*tenant
	cert    tls.Certificate
}

func Open(dir string) (*Service, error) {
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || fi.Mode().Perm()&0077 != 0 {
		return nil, ErrInvalid
	}
	raw, err := readFile(filepath.Join(dir, "access.json"), maxBody, true)
	var catalog []Account
	if err != nil || decode(raw, &catalog) != nil || len(catalog) < 1 || len(catalog) > 32 {
		return nil, ErrInvalid
	}
	key, err := readFile(filepath.Join(dir, "server.key"), 16384, true)
	if err != nil {
		return nil, err
	}
	crt, err := readFile(filepath.Join(dir, "server.crt"), 65536, false)
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(crt, key)
	if err != nil {
		return nil, err
	}
	var pool *x509.CertPool
	ca, err := readFile(filepath.Join(dir, "upstream-ca.crt"), 65536, false)
	if err == nil {
		pool = x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca) {
			return nil, ErrInvalid
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	s := &Service{api: make(map[string]principal), certs: make(map[string]*tenant), cert: cert}
	names := map[string]bool{}
	for _, a := range catalog {
		if names[a.Tenant] || s.certs[a.ClientCert] != nil || a.validate() != nil {
			s.Close()
			return nil, ErrInvalid
		}
		names[a.Tenant] = true
		t, err := openTenant(dir, a, pool)
		if err != nil {
			s.Close()
			return nil, err
		}
		s.tenants = append(s.tenants, t)
		s.certs[a.ClientCert] = t
		for i, hash := range []string{a.Admin, a.Reader} {
			if hash == "" {
				continue
			}
			if s.api[hash].t != nil {
				s.Close()
				return nil, ErrInvalid
			}
			s.api[hash] = principal{t, i == 0}
		}
	}
	return s, nil
}

func openTenant(dir string, a Account, roots *x509.CertPool) (*tenant, error) {
	path := filepath.Join(dir, a.Tenant+".db")
	fi, err := os.Lstat(path)
	if err == nil && (!fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0) || err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, ErrInvalid
	}
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	secret, _ := hex.DecodeString(a.StateKey)
	t := &tenant{db: db, config: a, secret: secret, client: client(a, roots), schedule: make(signal, 1), changed: make(chan struct{}), targets: make(map[string]*delivery)}
	for _, dst := range a.Targets {
		key, _ := hex.DecodeString(dst.Key)
		t.targets[dst.Name] = &delivery{make(signal, 1), t, dst, []byte("out/" + dst.Name), digest(encode(dst)), key}
	}
	if err := t.init(); err != nil {
		db.Close()
		return nil, err
	}
	return t, nil
}

func (s *Service) Close() error {
	var result error
	for _, t := range s.tenants {
		t.client.CloseIdleConnections()
		result = errors.Join(result, t.db.Close())
	}
	return result
}

// Serve owns all workers until cancellation. Any storage error stops the
// listener and all workers instead of continuing on stale in-memory state.
func (s *Service) Serve(ctx context.Context, ln net.Listener) error {
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || !addr.IP.IsLoopback() {
		return ErrInvalid
	}
	group, ctx := errgroup.WithContext(ctx)
	for _, t := range s.tenants {
		group.Go(func() error { return t.schedule.run(ctx, t.apply) })
		for _, d := range t.targets {
			group.Go(func() error { return d.run(ctx, d.step) })
		}
	}
	server := &http.Server{Handler: http.NewCrossOriginProtection().Handler(http.HandlerFunc(s.handle)),
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{s.cert},
			ClientAuth: tls.RequestClientCert, SessionTicketsDisabled: true},
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second,
		MaxHeaderBytes: 8192, IdleTimeout: 30 * time.Second}
	group.Go(func() error {
		err := server.ServeTLS(ln, "", "")
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	})
	group.Go(func() error {
		<-ctx.Done()
		stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(stop); err != nil {
			return errors.Join(err, server.Close())
		}
		return nil
	})
	return group.Wait()
}
