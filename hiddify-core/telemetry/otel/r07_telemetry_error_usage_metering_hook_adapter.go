// Package otel forwards a small set of tenant-authorized measurements to
// the R07 OTLP receiver. It never accepts arbitrary span names or attributes.
package otel

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/hiddify/hiddify-core/auth/rebac/contract"
	"github.com/hiddify/hiddify-core/internal/provider"
	bolt "go.etcd.io/bbolt"
)

const (
	Path        = "/api/v2/vipro_vpn/r07-telemetry-error-usage-metering-hook"
	Version     = "contracts.telemetry.otel.v1"
	Event       = "com.aether.r28.r07_telemetry_error_usage_metering_hook.v1"
	unavailable = "OWN14_PROVIDER_UNAVAILABLE"
)

type Config struct {
	HealthPath       string `json:"health_path,omitempty"`
	Endpoint         string `json:"endpoint"`
	Token            string `json:"token"`
	LocalOnly        bool   `json:"local_only"`
	SlowMS           int64  `json:"slow_ms"`
	PricePerThousand int64  `json:"microusd_per_1000_tokens"`
	CostThreshold    int64  `json:"cost_alert_microusd"`
}

func (c Config) Valid() bool {
	if c.SlowMS < 0 || c.SlowMS > 86400000 || c.PricePerThousand < 0 || c.PricePerThousand > 1000000000 ||
		c.CostThreshold < 0 || (c.PricePerThousand == 0) != (c.CostThreshold == 0) {
		return false
	}
	if c.LocalOnly {
		return c.Endpoint == "" && c.Token == "" && c.HealthPath == ""
	}
	u, err := url.Parse(c.Endpoint)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil &&
		(u.Path == "/i/v1/traces" || u.Path == "/v1/traces") && c.Endpoint == "https://"+u.Host+u.Path &&
		(c.HealthPath == "" || c.HealthPath == "/healthz" || c.HealthPath == "/_liveness") &&
		c.Token != "" && !strings.ContainsAny(c.Token, " \t\r\n")
}

type Authorize func(*http.Request, string) (int, string)

type Hook struct {
	config    Config
	db        *bolt.DB
	client    *http.Client
	authorize Authorize
	now       func() time.Time
	wait      func(context.Context, int) error
	circuit   provider.Circuit
	offline   atomic.Bool
	reserved  uint64 // guarded by the single database writer
}

func New(c Config, db *bolt.DB, client *http.Client, authorize Authorize) *Hook {
	if c.SlowMS == 0 {
		c.SlowMS = 1000
	}
	if c.HealthPath == "" {
		c.HealthPath = "/healthz"
	}
	// Never forward the project token on a redirect.
	transport := *client
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	transport.Jar = nil
	return &Hook{config: c, db: db, client: &transport, authorize: authorize, now: time.Now, wait: provider.Jitter}
}

type response struct {
	ID        string `json:"correlation_id"`
	Code      string `json:"code"`
	Retryable bool   `json:"retryable"`
	Degraded  bool   `json:"degraded_fallback_used"`
	Sampled   bool   `json:"sampled"`
}

// The JSON representation of 64-bit counters is a canonical decimal string.
func counter(s string, limit int64) (int64, bool) {
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil && n >= 0 && n <= limit && strconv.FormatInt(n, 10) == s
}

func decode(r *http.Request) (string, observation, bool) {
	var v, tenant, duration, traffic string
	var o observation
	if !provider.DecodeStrings(r, map[string]*string{
		"version": &v, "tenant_id": &tenant, "operation": &o.Operation, "outcome": &o.Outcome, "duration_us": &duration, "bytes": &traffic,
	}) || v != Version || tenant == "" {
		return "", o, false
	}
	var ok bool
	switch o.Operation {
	case "core.start", "core.restart", "protocol.import":
		o.DurationUS, ok = counter(duration, 86400000000)
		ok = ok && traffic == "" && (o.Outcome == "ok" || o.Outcome == "error" || o.Outcome == "cancelled")
	case "core.traffic":
		o.Bytes, ok = counter(traffic, 1<<50)
		ok = ok && duration == "" && o.Outcome == "ok"
	}
	return tenant, o, ok
}

// A burst may contain up to 32 complete v1 objects. Validate the entire
// batch and its single tenant before making one fresh authorization check.
func decodeBatch(r *http.Request) (string, []observation, bool) {
	raw, err := io.ReadAll(r.Body)
	if err != nil || len(raw) == 0 {
		return "", nil, false
	}
	var items []json.RawMessage
	if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("[")) {
		if json.Unmarshal(raw, &items) != nil || len(items) == 0 || len(items) > 32 {
			return "", nil, false
		}
	} else {
		items = []json.RawMessage{raw}
	}
	var tenant string
	events := make([]observation, 0, len(items))
	for _, item := range items {
		if len(item) > 1024 {
			return "", nil, false
		}
		one := r.WithContext(r.Context())
		one.Body = io.NopCloser(bytes.NewReader(item))
		id, o, ok := decode(one)
		if !ok || (tenant != "" && tenant != id) {
			return "", nil, false
		}
		tenant = id
		events = append(events, o)
	}
	return tenant, events, true
}

func (h *Hook) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	d := response{ID: rand.Text(), Code: "INVALID_REQUEST"}
	status := http.StatusBadRequest
	if r.Method == http.MethodPost && r.URL.Path == Path && r.URL.RawQuery == "" {
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		if tenant, events, valid := decodeBatch(r); valid {
			ctx, cancel := context.WithTimeout(r.Context(), contract.Timeout)
			defer cancel()
			status, d.Code = h.authorize(r.WithContext(ctx), tenant)
			if status == http.StatusOK {
				sampled, err := h.record(events...)
				status = http.StatusAccepted
				d.Sampled = sampled
				switch {
				case err != nil:
					status = http.StatusServiceUnavailable
					d.Code = unavailable
				case h.offline.Load():
					// The local transaction committed. Do not ask the app to send it twice.
					d.Code = unavailable
					d.Degraded = true
				case h.config.LocalOnly:
					d.Code = "LOCAL_ONLY"
				}
			}
		}
	}
	d.Retryable = status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(d)
}

// RecordAI is called only for authorized, opted-in requests. Token counts
// come from the owner response, never from caller-supplied usage or prices.
func (h *Hook) RecordAI(failed bool, durationUS, tokens int64) {
	o := observation{Operation: "ai.import_tip", Outcome: "ok", DurationUS: durationUS}
	if failed {
		o.Outcome = "error"
	}
	if tokens > 0 && tokens <= 10000000 {
		o.Tokens = tokens
		o.Cost = (tokens*h.config.PricePerThousand + 999) / 1000
	}
	if _, err := h.record(o); err != nil {
		h.offline.Store(true)
	}
}
