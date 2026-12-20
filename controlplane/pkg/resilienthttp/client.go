// Package resilienthttp implements the [SES-2] resilient external HTTP adapter:
// SSRF private-IP blocklist, 1500ms connect / 5000ms request timeouts,
// 3 jittered retries on 429/5xx, 5-fail/30s per-tenant sliding-window circuit breaker,
// and deterministic degraded fallback errors.
package resilienthttp

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	DefaultConnectTimeout = 1500 * time.Millisecond
	DefaultRequestTimeout = 5000 * time.Millisecond
	DefaultMaxRetries     = 3
	DefaultFailureLimit   = 5
	DefaultWindow         = 30 * time.Second
)

var (
	ErrSSRFBlocked   = errors.New("resilienthttp: target address blocked by SSRF policy")
	ErrCircuitOpen   = errors.New("OWN_PROVIDER_UNAVAILABLE")
	ErrInvalidScheme = errors.New("resilienthttp: only http and https schemes are allowed")
)

// Config configures a Client.
type Config struct {
	ProviderCode         string
	ConnectTimeout       time.Duration
	RequestTimeout       time.Duration
	MaxRetries           int
	FailureLimit         int
	Window               time.Duration
	BaseBackoff          time.Duration
	AllowLoopbackForTest bool
}

// Client is an SSRF-safe, circuit-broken, retrying HTTP client.
type Client struct {
	cfg        Config
	httpClient *http.Client
	mu         sync.Mutex
	failures   map[string][]time.Time
	now        func() time.Time
}

// NewClient constructs a resilient HTTP client with [SES-2] defaults.
func NewClient(cfg Config) *Client {
	if cfg.ProviderCode == "" {
		cfg.ProviderCode = "OWN00_PROVIDER_UNAVAILABLE"
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = DefaultConnectTimeout
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = DefaultRequestTimeout
	}
	if cfg.MaxRetries <= 0 {
		cfg.MaxRetries = DefaultMaxRetries
	}
	if cfg.FailureLimit <= 0 {
		cfg.FailureLimit = DefaultFailureLimit
	}
	if cfg.Window <= 0 {
		cfg.Window = DefaultWindow
	}
	if cfg.BaseBackoff <= 0 {
		cfg.BaseBackoff = 25 * time.Millisecond
	}

	dialer := &net.Dialer{Timeout: cfg.ConnectTimeout}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if err := validateHostIPs(host, cfg.AllowLoopbackForTest); err != nil {
				return nil, err
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(host, port))
		},
	}

	return &Client{
		cfg: cfg,
		httpClient: &http.Client{
			Timeout:   cfg.RequestTimeout,
			Transport: transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 3 {
					return errors.New("resilienthttp: too many redirects")
				}
				return validateURL(req.URL, cfg.AllowLoopbackForTest)
			},
		},
		failures: make(map[string][]time.Time),
		now:      time.Now,
	}
}

// ValidateURL checks whether rawURL is safe from SSRF.
func ValidateURL(rawURL string, allowLoopback bool) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	return validateURL(u, allowLoopback)
}

func validateURL(u *url.URL, allowLoopback bool) error {
	if u == nil {
		return ErrInvalidScheme
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ErrInvalidScheme
	}
	host := u.Hostname()
	if host == "" {
		return ErrSSRFBlocked
	}
	if !allowLoopback && (strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".local")) {
		return ErrSSRFBlocked
	}
	return validateHostIPs(host, allowLoopback)
}

func validateHostIPs(host string, allowLoopback bool) error {
	if ip := net.ParseIP(host); ip != nil {
		if isBlockedIP(ip, allowLoopback) {
			return ErrSSRFBlocked
		}
		return nil
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return err
	}
	for _, ip := range ips {
		if isBlockedIP(ip, allowLoopback) {
			return ErrSSRFBlocked
		}
	}
	return nil
}

func isBlockedIP(ip net.IP, allowLoopback bool) bool {
	if allowLoopback && ip.IsLoopback() {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	// Block cloud metadata 169.254.169.254 and CGNAT 100.64.0.0/10
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
		if ip4[0] == 169 && ip4[1] == 254 {
			return true
		}
	}
	return false
}

// IsCircuitOpen returns true if tenantID has reached FailureLimit failures within Window.
func (c *Client) IsCircuitOpen(tenantID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	cutoff := c.now().Add(-c.cfg.Window)
	kept := c.pruneLocked(tenantID, cutoff)
	return len(kept) >= c.cfg.FailureLimit
}

func (c *Client) recordFailure(tenantID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	cutoff := now.Add(-c.cfg.Window)
	kept := c.pruneLocked(tenantID, cutoff)
	c.failures[tenantID] = append(kept, now)
}

func (c *Client) recordSuccess(tenantID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.failures, tenantID)
}

func (c *Client) pruneLocked(tenantID string, cutoff time.Time) []time.Time {
	list := c.failures[tenantID]
	kept := list[:0]
	for _, ts := range list {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	c.failures[tenantID] = kept
	return kept
}

func jitterDuration(base time.Duration, attempt int) time.Duration {
	shift := base << attempt
	var b [8]byte
	_, _ = rand.Read(b[:])
	n := binary.LittleEndian.Uint64(b[:])
	jitter := time.Duration(n % uint64(base+1))
	return shift + jitter
}

// Do executes req for tenantID with SSRF check, circuit breaker, and jittered retries on 429/5xx.
func (c *Client) Do(ctx context.Context, tenantID string, req *http.Request) (*http.Response, error) {
	if err := validateURL(req.URL, c.cfg.AllowLoopbackForTest); err != nil {
		return nil, err
	}
	if c.IsCircuitOpen(tenantID) {
		return nil, fmt.Errorf("%w: %s", ErrCircuitOpen, c.cfg.ProviderCode)
	}

	var lastErr error
	for attempt := 0; attempt <= c.cfg.MaxRetries; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(jitterDuration(c.cfg.BaseBackoff, attempt-1))
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}

		cloned := req.Clone(ctx)
		resp, err := c.httpClient.Do(cloned)
		if err != nil {
			lastErr = err
			c.recordFailure(tenantID)
			if c.IsCircuitOpen(tenantID) {
				return nil, fmt.Errorf("%w: %s", ErrCircuitOpen, c.cfg.ProviderCode)
			}
			continue
		}

		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			lastErr = fmt.Errorf("upstream status %d", resp.StatusCode)
			c.recordFailure(tenantID)
			if c.IsCircuitOpen(tenantID) {
				return nil, fmt.Errorf("%w: %s", ErrCircuitOpen, c.cfg.ProviderCode)
			}
			continue
		}

		c.recordSuccess(tenantID)
		return resp, nil
	}

	return nil, fmt.Errorf("%w: %s (%v)", ErrCircuitOpen, c.cfg.ProviderCode, lastErr)
}
