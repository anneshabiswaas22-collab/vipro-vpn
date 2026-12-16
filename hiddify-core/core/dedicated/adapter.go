package dedicated

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// A private Unix socket is the only outbound transport. Paths come from
// the operator, never an API request. No proxy, DNS, redirects or TCP.
type bridge struct {
	client   *http.Client
	mu       sync.Mutex
	failures []time.Time
	retryAt  time.Time
	probing  bool
}

func newBridge(socket string) (*bridge, error) {
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return nil, errors.New("expected an absolute local socket path")
	}
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		dialer := net.Dialer{Timeout: 1500 * time.Millisecond}
		return dialer.DialContext(ctx, "unix", socket)
	}}
	return &bridge{client: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

var errBridge = errors.New("local provider unavailable")

// After five errors within 30 seconds, admit only one probe per 15 seconds.
func (b *bridge) ready(ctx context.Context) bool {
	b.mu.Lock()
	if b.retryAt.IsZero() {
		b.mu.Unlock()
		return true
	}
	if b.probing || time.Now().Before(b.retryAt) {
		b.mu.Unlock()
		return false
	}
	b.probing = true
	b.mu.Unlock()
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://localhost/healthz", nil)
	resp, err := b.client.Do(req)
	ok := err == nil && resp.StatusCode == http.StatusOK
	if resp != nil {
		resp.Body.Close()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.probing = false
	if ok {
		b.failures = nil
		b.retryAt = time.Time{}
	} else {
		b.retryAt = time.Now().Add(15 * time.Second)
	}
	return ok
}

func (b *bridge) failed() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.retryAt.IsZero() {
		return
	}
	now := time.Now()
	for len(b.failures) > 0 && now.Sub(b.failures[0]) > 30*time.Second {
		b.failures = b.failures[1:]
	}
	b.failures = append(b.failures, now)
	if len(b.failures) >= 5 {
		b.retryAt = now.Add(15 * time.Second)
	}
}

func (b *bridge) post(ctx context.Context, path string, body []byte, headers http.Header) ([]byte, error) {
	if !b.ready(ctx) {
		return nil, errBridge
	}
	for attempt := 0; attempt <= 3; attempt++ {
		if attempt > 0 {
			delay := time.Duration(5+rand.IntN(10)) * time.Millisecond << (attempt - 1)
			// Leave room for all three retries within the model budget.
			if path == "/v1/structured" {
				delay = time.Duration(500+rand.IntN(500)) * time.Microsecond << (attempt - 1)
			}
			select {
			case <-ctx.Done():
				b.failed()
				return nil, ctx.Err()
			case <-time.After(delay):
			}
		}
		req, _ := http.NewRequestWithContext(ctx, "POST", "http://localhost"+path, bytes.NewReader(body))
		req.Header = headers.Clone()
		req.Header.Set("Content-Type", "application/json")
		resp, err := b.client.Do(req)
		if err != nil {
			break
		}
		const maxReply = 4096
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
		resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 && readErr == nil && len(data) <= maxReply {
			return data, nil
		}
		if resp.StatusCode != 429 && resp.StatusCode < 500 {
			break
		}
	}
	b.failed()
	return nil, errBridge
}

type prediction struct {
	SourceSHA256 string `json:"source_sha256"`
	ConfidenceBP *int   `json:"confidence_bp"`
	Evidence     struct {
		Start  *int   `json:"start"`
		End    *int   `json:"end"`
		Status string `json:"status"`
	} `json:"evidence"`
}

// Verify both the source and the entire cited token. Missing offsets must
// not be confused with valid zero values.
func (p prediction) apply(a *Analysis, source string) bool {
	e := p.Evidence
	if p.SourceSHA256 != a.SourceSHA256 || p.ConfidenceBP == nil || *p.ConfidenceBP < 0 || *p.ConfidenceBP > 10000 ||
		e.Start == nil || e.End == nil {
		return false
	}
	start, end := *e.Start, *e.End
	if start < 0 || end <= start || end > len(source) || start > 0 && source[start-1] != '\n' ||
		end < len(source) && source[end] != '\n' || source[start:end] != e.Status || !slices.Contains(checks, e.Status) {
		return false
	}
	// A positive citation must never conceal mixed or failed observations.
	if e.Status == "AVAILABLE" && a.Score != 100 {
		return false
	}
	a.Evidence = Span{start, end, e.Status}
	a.ConfidenceBP = a.ConfidenceBP * *p.ConfidenceBP / 10000
	a.Method = "r38"
	return true
}

func analyze(ctx context.Context, r Report, model *bridge) Analysis {
	a, source := summarize(r)
	if a.FallbackReason != "" {
		return a
	}
	if model == nil {
		a.FallbackReason = "local_only"
		return a
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	payload := encode(map[string]any{
		"version": Version, "task": "regional_health_evidence", "source": source,
		"source_sha256": a.SourceSHA256, "schema": modelSchema(),
	})
	raw, err := model.post(ctx, "/v1/structured", payload, http.Header{})
	var p prediction
	switch {
	case err != nil:
		a.FallbackReason = "provider_unavailable"
	case json.Unmarshal(raw, &p, json.RejectUnknownMembers(true)) != nil || !p.apply(&a, source):
		model.failed()
		a.FallbackReason = "unverified_output"
	}
	return a
}

type callback struct {
	endpoint *bridge
	secret   []byte
}

func (c callback) deliver(ctx context.Context, event Event) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	body := encode(event)
	mac := hmac.New(sha256.New, c.secret)
	mac.Write(body)
	_, err := c.endpoint.post(ctx, "/events", body, http.Header{
		"X-Vipro-Delivery":  {event.ID},
		"X-Vipro-Signature": {"sha256=" + hex.EncodeToString(mac.Sum(nil))},
	})
	return err
}
