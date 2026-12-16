package router

import (
	"bytes"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/hiddify/hiddify-core/internal/provider"
)

// Origin is an HTTPS origin without a path. The owner may expose /health
// instead of the platform's /healthz.
type Endpoint struct {
	Origin     string `json:"origin"`
	Model      string `json:"model"`
	Token      string `json:"token"`
	HealthPath string `json:"health_path,omitempty"`
}

func (e Endpoint) valid() bool {
	u, err := url.Parse(e.Origin)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil &&
		e.Origin == "https://"+u.Host &&
		e.Model != "" && len(e.Model) <= 128 && e.Token != "" && !strings.ContainsAny(e.Token, " \r\n\t") &&
		(e.HealthPath == "" || e.HealthPath == "/health" || e.HealthPath == "/healthz")
}

type upstream struct {
	endpoint Endpoint
	client   *http.Client
	circuit  provider.Circuit
	now      func() time.Time
	wait     func(context.Context, int) error
}

func newUpstream(e *Endpoint, c *http.Client) *upstream {
	if e == nil {
		return nil
	}
	// Do not depend on a caller's redirect policy for protecting model data.
	client := *c
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client.Jar = nil
	return &upstream{endpoint: *e, client: &client, now: time.Now, wait: provider.Jitter}
}

func (u *upstream) healthy(ctx context.Context) bool {
	path := u.endpoint.HealthPath
	if path == "" {
		path = "/healthz"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.endpoint.Origin+path, nil)
	if err != nil {
		return false
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

type outcome int

const (
	unavailableUpstream outcome = iota
	rejected
	accepted
)

type message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// These are the fields accepted by R38 ChatCompletionRequest. The alias
// selects the owner's cost/latency/quality policy for the enrolled tenant.
type completion struct {
	Model       string    `json:"model"`
	Messages    []message `json:"messages"`
	Temperature float64   `json:"temperature"`
	MaxTokens   int       `json:"max_tokens"`
	Stream      bool      `json:"stream"`
}

type suggestion struct {
	tip    string
	tokens int64
}

func (u *upstream) ask(ctx context.Context, s signals, id string) (suggestion, outcome) {
	if !u.circuit.Ready(ctx, u.now(), u.healthy) {
		return suggestion{}, unavailableUpstream
	}
	allowed := s.tips()
	facts, _ := json.Marshal(s)
	body, _ := json.Marshal(completion{Model: u.endpoint.Model, MaxTokens: 16, Messages: []message{
		{"system", "Choose the most relevant VPN profile import precaution. Do not use tools. Return only one of these identifiers. " + strings.Join(allowed, ", ")},
		{"user", string(facts)},
	}})
	for attempt := 0; ; attempt++ {
		tip, state, retry := u.call(ctx, body, id, allowed)
		if state != unavailableUpstream {
			return tip, state
		}
		if !retry || attempt == 3 || u.wait(ctx, attempt) != nil {
			if ctx.Err() != context.Canceled {
				u.circuit.Failed(u.now())
			}
			return suggestion{}, unavailableUpstream
		}
	}
}

func (u *upstream) call(ctx context.Context, body []byte, id string, allowed []string) (suggestion, outcome, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.endpoint.Origin+"/v1/chat/completions", bytes.NewReader(body))
	if err != nil {
		return suggestion{}, rejected, false
	}
	req.Header.Set("Authorization", "Bearer "+u.endpoint.Token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", id)
	resp, err := u.client.Do(req)
	if err != nil {
		return suggestion{}, unavailableUpstream, false
	}
	defer resp.Body.Close()
	if resp.StatusCode == 429 || resp.StatusCode >= 500 && resp.StatusCode < 600 {
		return suggestion{}, unavailableUpstream, true
	}
	typ, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != 200 || typ != "application/json" {
		return suggestion{}, rejected, false
	}
	const max = 16 << 10
	data, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil || len(data) > max {
		return suggestion{}, rejected, false
	}
	tip, ok := validateReply(data, allowed)
	if !ok {
		return suggestion{}, rejected, false
	}
	return tip, accepted, false
}

// The owner may add usage and complexity metadata. No provider text,
// reasoning, tool requests or metadata crosses back into the application.
func validateReply(data []byte, allowed []string) (suggestion, bool) {
	var reply struct {
		ID         string          `json:"id"`
		Object     string          `json:"object"`
		Model      string          `json:"model"`
		Created    int64           `json:"created"`
		Usage      json.RawMessage `json:"usage"`
		Complexity json.RawMessage `json:"complexity"`
		Choices    []struct {
			Index   *int   `json:"index"`
			Finish  string `json:"finish_reason"`
			Message struct {
				Role    string            `json:"role"`
				Content string            `json:"content"`
				Tools   []json.RawMessage `json:"tool_calls"`
				Audio   json.RawMessage   `json:"audio"`
			} `json:"message"`
		} `json:"choices"`
	}
	// Reject duplicate keys (including nested ones), invalid UTF-8 and
	// case variants before interpreting a provider's safety decision.
	if jsonv2.Unmarshal(data, &reply, jsonv2.RejectUnknownMembers(true)) != nil || reply.Object != "chat.completion" ||
		reply.ID == "" || reply.Created <= 0 || reply.Model == "" || len(reply.Choices) != 1 {
		return suggestion{}, false
	}
	choice := reply.Choices[0]
	msg := choice.Message
	tip := strings.TrimSpace(msg.Content)
	if choice.Index == nil || *choice.Index != 0 || choice.Finish != "stop" || msg.Role != "assistant" || len(msg.Tools) != 0 ||
		(msg.Audio != nil && string(msg.Audio) != "null") || !slices.Contains(allowed, tip) {
		return suggestion{}, false
	}
	var usage struct {
		Total int64 `json:"total_tokens"`
	}
	if json.Unmarshal(reply.Usage, &usage) != nil || usage.Total < 0 || usage.Total > 10_000_000 {
		usage.Total = 0
	}
	return suggestion{tip: tip, tokens: usage.Total}, true
}
