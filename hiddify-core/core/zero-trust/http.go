package zerotrust

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"google.golang.org/grpc/codes"
)

const (
	Path      = "/api/v2/vipro_vpn/zero-trust-enterprise-split-tunneling"
	EventName = "com.aether.r28.zero_trust_enterprise_split_tunneling.v1"
)

// Authenticate maps an opaque credential to a trusted tenant and role.
type Authenticate func(token string) (tenant string, canWrite bool, ok bool)

type transport struct {
	service *Service
	auth    Authenticate
}

var bearerHeader = regexp.MustCompile(`^Bearer ([a-zA-Z0-9._~+/-]+=*)$`)

func (t *transport) authorize(headers []string) (string, bool, bool) {
	if t.auth == nil || len(headers) != 1 {
		return "", false, false
	}
	match := bearerHeader.FindStringSubmatch(headers[0])
	if match == nil {
		return "", false, false
	}
	tenant, write, ok := t.auth(match[1])
	return tenant, write, ok && validToken(tenant)
}

// NewHandler serves the authorized split-tunnel policy API. Only the
// credential resolver can assign a tenant, including on read-only requests.
func NewHandler(s *Service, auth Authenticate) http.Handler {
	return &transport{s, auth}
}

func (t *transport) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	tenant, write, ok := t.authorize(r.Header.Values("Authorization"))
	if !ok {
		w.Header().Set("WWW-Authenticate", "Bearer")
		reject(w, http.StatusUnauthorized, "UNAUTHORIZED")
		return
	}
	if r.URL.Path == Path {
		switch {
		case r.Method != http.MethodPost:
			w.Header().Set("Allow", http.MethodPost)
			reject(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
		case !write:
			reject(w, http.StatusForbidden, "FORBIDDEN")
		default:
			t.submit(w, r, tenant)
		}
		return
	}
	rest, matched := strings.CutPrefix(r.URL.Path, Path+"/")
	id, suffix, stream := strings.Cut(rest, "/")
	if !matched || id == "" || (stream && suffix != "events") {
		reject(w, http.StatusNotFound, "NOT_FOUND")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		reject(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
		return
	}
	if stream {
		t.events(w, r, tenant, id)
		return
	}
	job, err := t.service.Get(tenant, id)
	if err != nil {
		rejectService(w, err)
		return
	}
	respond(w, http.StatusOK, job)
}

func (t *transport) submit(w http.ResponseWriter, r *http.Request, tenant string) {
	keys := r.Header.Values("Idempotency-Key")
	if len(keys) != 1 || !validToken(keys[0]) {
		reject(w, http.StatusBadRequest, "INVALID_IDEMPOTENCY_KEY")
		return
	}
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || len(r.Header.Values("Content-Type")) != 1 || media != "application/json" ||
		(params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8")) {
		reject(w, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE")
		return
	}
	body := &io.LimitedReader{R: r.Body, N: MaxRequestBytes + 1}
	req, err := DecodeRequest(body)
	if body.N == 0 {
		reject(w, http.StatusRequestEntityTooLarge, "REQUEST_TOO_LARGE")
		return
	}
	if err != nil {
		reject(w, http.StatusBadRequest, "INVALID_REQUEST")
		return
	}
	job, err := t.service.submit(r.Context(), tenant, keys[0], req, true)
	if err != nil {
		rejectService(w, err)
		return
	}
	w.Header().Set("Location", Path+"/"+job.ID)
	respond(w, http.StatusAccepted, job)
}

func (t *transport) events(w http.ResponseWriter, r *http.Request, tenant, id string) {
	var after uint64
	if ids := r.Header.Values("Last-Event-ID"); len(ids) != 0 {
		n, err := strconv.ParseUint(ids[0], 10, 63)
		if err != nil || len(ids) != 1 {
			reject(w, http.StatusBadRequest, "INVALID_EVENT_ID")
			return
		}
		after = n
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	events, err := t.watch(ctx, tenant, id)
	if err != nil {
		rejectService(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	controller := http.NewResponseController(w)
	for event := range events {
		job := event.job
		if uint64(job.Sequence) <= after {
			// Stop automatic retries once the client saw the terminal state.
			if terminalStatus(job.Status) {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			continue
		}
		data, err := event.sseFrame()
		if err != nil {
			return
		}
		if _, err := w.Write(data); err != nil {
			return
		}
		if err := controller.Flush(); err != nil {
			return
		}
	}
}

func terminalStatus(status string) bool {
	return status == "succeeded" || status == "failed" || status == "degraded"
}

// Never expose internal errors, tenant identifiers, or credentials.
type problem struct {
	Code          string `json:"code"`
	Retryable     bool   `json:"retryable"`
	Degraded      bool   `json:"degraded_fallback_used"`
	CorrelationID string `json:"correlation_id"`
}

func failure(name string, retryable bool) problem {
	return problem{Code: name, Retryable: retryable, CorrelationID: rand.Text()}
}

type serviceFailure struct {
	http      int
	rpc       codes.Code
	code      string
	retryable bool
}

func classify(err error) serviceFailure {
	switch {
	case errors.Is(err, ErrNotFound):
		return serviceFailure{404, codes.NotFound, "NOT_FOUND", false}
	case errors.Is(err, ErrInvalid):
		return serviceFailure{400, codes.InvalidArgument, "INVALID_REQUEST", false}
	case errors.Is(err, ErrConflict):
		return serviceFailure{409, codes.AlreadyExists, "IDEMPOTENCY_CONFLICT", false}
	case errors.Is(err, ErrBusy):
		return serviceFailure{429, codes.ResourceExhausted, "BUSY", true}
	case errors.Is(err, context.Canceled):
		return serviceFailure{408, codes.Canceled, "CANCELED", false}
	case errors.Is(err, context.DeadlineExceeded):
		return serviceFailure{504, codes.DeadlineExceeded, "DEADLINE_EXCEEDED", true}
	case errors.Is(err, ErrUnavailable):
		return serviceFailure{503, codes.Unavailable, "OWN28_PROVIDER_UNAVAILABLE", true}
	default:
		return serviceFailure{500, codes.Internal, "INTERNAL_ERROR", true}
	}
}

func rejectService(w http.ResponseWriter, err error) {
	f := classify(err)
	reject(w, f.http, f.code)
}

func reject(w http.ResponseWriter, status int, name string) {
	p := failure(name, status == http.StatusTooManyRequests || status >= 500)
	if p.Retryable {
		w.Header().Set("Retry-After", "1")
	}
	w.Header().Set("X-Correlation-ID", p.CorrelationID)
	respond(w, status, p)
}

func respond(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
