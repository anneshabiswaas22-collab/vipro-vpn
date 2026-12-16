// Package rebac adapts a single enrolled desktop identity to the R22
// organization schema. It never stores or evaluates R22 relationships.
package rebac

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/hiddify/hiddify-core/auth/rebac/contract"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

var digestPattern = regexp.MustCompile("^[a-f0-9]{64}$")

type request struct {
	Version  string `json:"version"`
	Tenant   string `json:"tenant_id"`
	Action   string `json:"action"`
	TagHash  string `json:"tag_sha256,omitempty"`
	ZedToken string `json:"zed_token,omitempty"`
}

type decision struct {
	Allowed   bool   `json:"allowed"`
	Code      string `json:"code"`
	Retryable bool   `json:"retryable"`
	Degraded  bool   `json:"degraded_fallback_used"`
	ID        string `json:"correlation_id"`
	Ticket    string `json:"ticket,omitempty"`
	ZedToken  string `json:"zed_token,omitempty"`
}

type ticket struct {
	tagHash string
	expires time.Time
}

type adapter struct {
	config   Config
	verifier *oidc.IDTokenVerifier
	client   v1.PermissionsServiceClient
	now      func() time.Time
	healthy  func(context.Context) bool
	backoff  func(context.Context, int) error
	record   func(request, decision) error

	// A single enrollment serializes decisions so a stale response cannot
	// overwrite a subsequent denial. Ticket consumption remains independent.
	gate      chan struct{}
	limits    limiter
	readUntil time.Time
	readToken string
	mu        sync.Mutex
	tickets   map[string]ticket
}

func newAdapter(c Config) *adapter {
	return &adapter{config: c, now: time.Now, backoff: jitter, gate: make(chan struct{}, 1), tickets: make(map[string]ticket)}
}

func bearer(r *http.Request) string {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return ""
	}
	value, ok := strings.CutPrefix(values[0], "Bearer ")
	if !ok || len(value) > 8192 || strings.ContainsAny(value, " \t\r\n") {
		return ""
	}
	return value
}

func (a *adapter) authenticate(ctx context.Context, token string) (time.Time, bool) {
	if token == "" {
		return time.Time{}, false
	}
	if local := a.config.Local; local != nil {
		sum := sha256.Sum256([]byte(token))
		return time.Time{}, subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(local.TokenSHA256)) == 1
	}
	id, err := a.verifier.Verify(ctx, token)
	if err != nil || id.Subject != a.config.R22.Subject {
		return time.Time{}, false
	}
	var claims struct {
		Tenant string `json:"tenant_id"`
	}
	return id.Expiry, id.Claims(&claims) == nil && claims.Tenant == a.config.Tenant
}

// Only exact field names with a single string value are accepted. In
// particular, a client cannot supply a subject, role, permission or object.
func decode(r *http.Request) (request, bool) {
	var q request
	typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || typ != "application/json" {
		return q, false
	}
	dec := json.NewDecoder(r.Body)
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return q, false
	}
	fields := map[string]*string{"version": &q.Version, "tenant_id": &q.Tenant, "action": &q.Action, "tag_sha256": &q.TagHash, "zed_token": &q.ZedToken}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return q, false
		}
		name, _ := key.(string)
		dest, ok := fields[name]
		if !ok || dec.Decode(dest) != nil || *dest == "" {
			return q, false
		}
		delete(fields, name)
	}
	if _, err := dec.Token(); err != nil || dec.Decode(new(any)) != io.EOF {
		return q, false
	}
	valid := q.Version == contract.Version && q.Tenant != "" && ((q.Action == contract.Read && q.TagHash == "" && len(q.ZedToken) <= 2048) ||
		(q.Action == contract.Run && digestPattern.MatchString(q.TagHash) && q.ZedToken == ""))
	return q, valid
}

func (a *adapter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost || r.URL.RawQuery != "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if r.URL.Path == contract.Path+"/consume" {
		a.consume(w, r)
		return
	}
	if r.URL.Path != contract.Path {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	q, ok := decode(r)
	d := decision{ID: rand.Text(), Code: "INVALID_REQUEST"}
	status := http.StatusBadRequest
	if ok {
		ctx, cancel := context.WithTimeout(r.Context(), contract.Timeout)
		defer cancel()
		status = a.authorize(ctx, q, bearer(r), &d)
		if a.record != nil && (status == http.StatusServiceUnavailable || d.Degraded || status == http.StatusForbidden) {
			if err := a.record(q, d); err != nil {
				d = decision{ID: d.ID, Code: "OWN19_PROVIDER_UNAVAILABLE", Retryable: true}
				status = http.StatusServiceUnavailable
			}
		}
	}
	trace.SpanFromContext(r.Context()).SetAttributes(
		attribute.String("vipro.decision", d.Code), attribute.Bool("vipro.degraded", d.Degraded),
		attribute.String("vipro.correlation_id", d.ID),
	)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(d)
}

func (a *adapter) authorize(ctx context.Context, q request, token string, d *decision) int {
	select {
	case a.gate <- struct{}{}:
		defer func() { <-a.gate }()
	default:
		d.Code = "RATE_LIMITED"
		d.Retryable = true
		return http.StatusTooManyRequests
	}
	if !a.limits.take(a.now()) {
		d.Code = "RATE_LIMITED"
		d.Retryable = true
		return http.StatusTooManyRequests
	}
	expiry, ok := a.authenticate(ctx, token)
	if !ok {
		d.Code = "UNAUTHENTICATED"
		return http.StatusUnauthorized
	}
	d.Code = "PERMISSION_DENIED"
	if q.Tenant != a.config.Tenant {
		return http.StatusForbidden
	}
	if local := a.config.Local; local != nil {
		if q.ZedToken != "" || (q.Action == contract.Run && local.Role != "operator") {
			return http.StatusForbidden
		}
	} else if status := a.remote(ctx, q, d); status != http.StatusOK {
		return status
	}
	now := a.now()
	if ctx.Err() != nil {
		*d = decision{ID: d.ID, Code: "OWN19_PROVIDER_UNAVAILABLE", Retryable: true}
		return http.StatusServiceUnavailable
	}
	if !expiry.IsZero() && !now.Before(expiry) {
		d.Code = "UNAUTHENTICATED"
		return http.StatusUnauthorized
	}
	if q.Action == contract.Run {
		a.mu.Lock()
		defer a.mu.Unlock()
		for key, t := range a.tickets {
			if !now.Before(t.expires) {
				delete(a.tickets, key)
			}
		}
		until := now.Add(10 * time.Second)
		if !expiry.IsZero() && expiry.Before(until) {
			until = expiry
		}
		d.Ticket = rand.Text()
		a.tickets[d.Ticket] = ticket{q.TagHash, until}
	}
	d.Allowed = true
	d.Code = "OK"
	return http.StatusOK
}

func (a *adapter) consume(w http.ResponseWriter, r *http.Request) {
	key := bearer(r)
	a.mu.Lock()
	t, ok := a.tickets[key]
	delete(a.tickets, key)
	a.mu.Unlock()
	tenants, tags := r.Header.Values("X-Vipro-Tenant"), r.Header.Values("X-Vipro-Tag-SHA256")
	if !ok || !a.now().Before(t.expires) || len(tenants) != 1 || tenants[0] != a.config.Tenant || len(tags) != 1 || tags[0] != t.tagHash {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
