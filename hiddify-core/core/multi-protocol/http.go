package mesh

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
)

const (
	Path      = "/api/v2/vipro_vpn/multi-protocol-sing-box-mesh-vless-wg"
	EventName = "com.aether.r28.multi_protocol_sing_box_mesh_vless_wg.v1"
)

// NewHandler scopes every operation to the tenant returned by authenticate.
// The caller must check credentials and permissions for the requested operation.
func NewHandler(s *Service, authenticate func(*http.Request) (string, bool)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		var tenant string
		var ok bool
		if authenticate != nil && len(r.Header.Values("Authorization")) <= 1 {
			tenant, ok = authenticate(r)
		}
		if !ok || !validToken(tenant) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			failHTTP(w, http.StatusUnauthorized, "UNAUTHORIZED")
			return
		}

		if r.URL.Path == Path {
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", http.MethodPost)
				failHTTP(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
				return
			}
			submitHTTP(w, r, s, tenant)
			return
		}
		rest, matched := strings.CutPrefix(r.URL.Path, Path+"/")
		id, tail, stream := strings.Cut(rest, "/")
		if !matched || id == "" || (stream && tail != "events") {
			failHTTP(w, http.StatusNotFound, "NOT_FOUND")
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			failHTTP(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
			return
		}
		if stream {
			streamHTTP(w, r, s, tenant, id)
			return
		}
		job, err := s.Get(tenant, id)
		if err != nil {
			serviceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, job)
	})
}

func submitHTTP(w http.ResponseWriter, r *http.Request, s *Service, tenant string) {
	keys := r.Header.Values("Idempotency-Key")
	if len(keys) != 1 || !validToken(keys[0]) {
		failHTTP(w, http.StatusBadRequest, "INVALID_IDEMPOTENCY_KEY")
		return
	}
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || len(r.Header.Values("Content-Type")) != 1 || media != "application/json" ||
		(params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8")) {
		failHTTP(w, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE")
		return
	}
	body := &io.LimitedReader{R: r.Body, N: MaxRequestBytes + 1}
	req, err := DecodeRequest(body)
	if body.N == 0 {
		failHTTP(w, http.StatusRequestEntityTooLarge, "REQUEST_TOO_LARGE")
		return
	}
	if err != nil {
		failHTTP(w, http.StatusBadRequest, "INVALID_REQUEST")
		return
	}
	job, err := s.Submit(r.Context(), tenant, keys[0], req)
	if err != nil {
		serviceError(w, err)
		return
	}
	w.Header().Set("Location", Path+"/"+job.ID)
	writeJSON(w, http.StatusAccepted, job)
}

func streamHTTP(w http.ResponseWriter, r *http.Request, s *Service, tenant, id string) {
	var after uint64
	if ids := r.Header.Values("Last-Event-ID"); len(ids) != 0 {
		n, err := strconv.ParseUint(ids[0], 10, 63)
		if err != nil || len(ids) != 1 {
			failHTTP(w, http.StatusBadRequest, "INVALID_EVENT_ID")
			return
		}
		after = n
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	events, err := s.Events(ctx, tenant, id)
	if err != nil {
		serviceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	controller := http.NewResponseController(w)
	for job := range events {
		if uint64(job.Sequence) <= after {
			// Stop EventSource retries only after the client saw a terminal event.
			switch job.Status {
			case "succeeded", "failed", "degraded":
				w.WriteHeader(http.StatusNoContent)
				return
			}
			continue
		}
		data, err := json.Marshal(job)
		if err != nil {
			return
		}
		if _, err := fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", job.Sequence, EventName, data); err != nil {
			return
		}
		if err := controller.Flush(); err != nil {
			return
		}
	}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func serviceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrNotFound):
		failHTTP(w, http.StatusNotFound, "NOT_FOUND")
	case errors.Is(err, ErrConflict):
		failHTTP(w, http.StatusConflict, "IDEMPOTENCY_CONFLICT")
	case errors.Is(err, ErrInvalid):
		failHTTP(w, http.StatusBadRequest, "INVALID_REQUEST")
	case errors.Is(err, ErrBusy):
		failHTTP(w, http.StatusTooManyRequests, "BUSY")
	case errors.Is(err, ErrUnavailable), errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		failHTTP(w, http.StatusServiceUnavailable, "OWN28_PROVIDER_UNAVAILABLE")
	default:
		failHTTP(w, http.StatusInternalServerError, "INTERNAL_ERROR")
	}
}

func failHTTP(w http.ResponseWriter, status int, code string) {
	retryable := status == http.StatusTooManyRequests || status >= 500
	if retryable {
		w.Header().Set("Retry-After", "1")
	}
	correlation := rand.Text()
	w.Header().Set("X-Correlation-ID", correlation)
	// Internal errors can include profile paths or credentials.
	writeJSON(w, status, map[string]any{
		"code":                   code,
		"retryable":              retryable,
		"degraded_fallback_used": false,
		"correlation_id":         correlation,
	})
}
