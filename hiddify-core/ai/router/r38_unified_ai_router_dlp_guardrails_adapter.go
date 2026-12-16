// Package router adapts profile import questions to the R38 OpenAI v1 owner.
// The only inputs allowed to reach a model are three categorical signals.
package router

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"slices"
	"time"

	"github.com/hiddify/hiddify-core/auth/rebac/contract"
	"github.com/hiddify/hiddify-core/internal/provider"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

const (
	Path        = "/api/v2/vipro_vpn/r38-unified-ai-router-dlp-guardrails"
	Version     = "contracts.ai.router.openai.v1"
	Event       = "com.aether.r28.r38_unified_ai_router_dlp_guardrails.v1"
	unavailable = "OWN04_PROVIDER_UNAVAILABLE"
)

// Config is provisioned with one tenant's credentials. Model names refer to
// owner-configured routing policies. Vipro never ranks models or executes tools.
type Config struct {
	Primary     *Endpoint `json:"primary"`
	BYOK        *Endpoint `json:"byok"`
	OfflineOnly bool      `json:"offline_only"`
}

func (c Config) Valid() bool {
	if c.OfflineOnly {
		return c.Primary == nil && c.BYOK == nil
	}
	return c.Primary != nil && c.Primary.valid() && (c.BYOK == nil || c.BYOK.valid())
}

// Authorize checks the enrolled identity and fresh permission to spend a
// model request. A denied request must never reach any fallback provider.
type Authorize func(r *http.Request, tenant string) (status int, code string)

type Adapter struct {
	authorize     Authorize
	primary, byok *upstream
	record        func(Trace)
}

func New(c Config, client *http.Client, authorize Authorize, record func(Trace)) *Adapter {
	return &Adapter{authorize: authorize, primary: newUpstream(c.Primary, client), byok: newUpstream(c.BYOK, client), record: record}
}

// The allowlist is the DLP boundary. Never accept a URL, a hostname, a
// client-authored prompt, a callback address, or a model name here.
type signals struct {
	Transport    string `json:"transport"`
	HostKind     string `json:"host_kind"`
	PrivateParts string `json:"private_parts"`
}

func decode(r *http.Request) (string, signals, bool) {
	var tenant, version string
	var s signals
	ok := provider.DecodeStrings(r, map[string]*string{
		"version": &version, "tenant_id": &tenant, "transport": &s.Transport, "host_kind": &s.HostKind, "private_parts": &s.PrivateParts,
	})
	return tenant, s, ok && version == Version && tenant != "" &&
		slices.Contains([]string{"http", "https", "other"}, s.Transport) &&
		slices.Contains([]string{"name", "international", "address", "unknown"}, s.HostKind) &&
		(s.PrivateParts == "present" || s.PrivateParts == "absent")
}

// The first applicable warning is the deterministic offline result.
func (s signals) tips() []string {
	var tips []string
	if s.Transport == "http" {
		tips = append(tips, "unencrypted")
	}
	if s.HostKind == "international" {
		tips = append(tips, "check_spelling")
	}
	if s.HostKind == "address" {
		tips = append(tips, "direct_address")
	}
	if s.PrivateParts == "present" {
		tips = append(tips, "keep_private")
	}
	return append(tips, "verify_source", "check_permissions")
}

type result struct {
	Code      string `json:"code"`
	ID        string `json:"correlation_id"`
	Retryable bool   `json:"retryable"`
	Degraded  bool   `json:"degraded_fallback_used"`
	Route     string `json:"route,omitempty"`
	Tip       string `json:"tip,omitempty"`
}

func (a *Adapter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	var tokens int64
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	status := http.StatusBadRequest
	out := result{ID: rand.Text(), Code: "INVALID_REQUEST"}
	if r.Method == http.MethodPost && r.URL.Path == Path && r.URL.RawQuery == "" {
		if tenant, s, ok := decode(r); ok {
			// Leave time for the local answer to reach the app before its 5 s deadline.
			ctx, cancel := context.WithTimeout(r.Context(), contract.Timeout-250*time.Millisecond)
			defer cancel()
			status, out.Code = a.authorize(r.WithContext(ctx), tenant)
			if status == http.StatusOK {
				tokens = a.route(ctx, s, &out)
			} else {
				out.Retryable = status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable
			}
		}
	}
	trace.SpanFromContext(r.Context()).SetAttributes(
		attribute.String("vipro.route", out.Route), attribute.String("vipro.result", out.Code),
		attribute.String("vipro.correlation_id", out.ID), attribute.Bool("vipro.degraded", out.Degraded),
	)
	if a.record != nil {
		a.record(Trace{
			Time: started.UTC(), ID: out.ID, Code: out.Code, Route: out.Route,
			DurationUS: time.Since(started).Microseconds(),
			Meter:      status == http.StatusOK && r.Header.Get("X-Vipro-Telemetry") == "1", Tokens: tokens,
		})
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(out)
}

func (a *Adapter) route(ctx context.Context, s signals, out *result) int64 {
	out.Route = "local"
	out.Tip = s.tips()[0]
	out.Code = "OK"
	if a.primary == nil {
		return 0
	}
	out.Degraded = true
	out.Code = unavailable
	out.Retryable = true
	for _, dest := range []struct {
		name    string
		service *upstream
	}{{"r38", a.primary}, {"byok", a.byok}} {
		if dest.service == nil || ctx.Err() != nil {
			return 0
		}
		answer, state := dest.service.ask(ctx, s, out.ID)
		switch state {
		case accepted:
			out.Code = "OK"
			out.Retryable = false
			out.Degraded = dest.name != "r38"
			out.Route = dest.name
			out.Tip = answer.tip
			return answer.tokens
		case rejected:
			// Never send refused or malformed content to a second provider.
			out.Code = "OWN04_OUTPUT_REJECTED"
			out.Retryable = false
			return 0
		}
	}
	return 0
}
