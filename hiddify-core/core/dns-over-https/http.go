package shield

import (
	"crypto/rand"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func single(h http.Header, name string) string {
	values := h.Values(name)
	if len(values) != 1 {
		return ""
	}
	return values[0]
}

func respond(w http.ResponseWriter, code int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(encode(data))
}

func reject(w http.ResponseWriter, status int, code string) {
	id := rand.Text()
	w.Header().Set("X-Correlation-ID", id)
	retry := status == 429 || status >= 500
	if retry {
		w.Header().Set("Retry-After", "1")
	}
	respond(w, status, map[string]any{"code": code, "retryable": retry, "degraded_fallback_used": false, "correlation_id": id})
}

func failure(w http.ResponseWriter, err error) {
	switch err {
	case ErrInvalid:
		reject(w, 400, "INVALID_REQUEST")
	case errMissing:
		reject(w, 404, "NOT_FOUND")
	case errConflict:
		reject(w, 409, "CONFLICT")
	default:
		reject(w, 503, "OWN28_PROVIDER_UNAVAILABLE")
	}
}

func (s *Service) handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.Path == "/dns-query" {
		s.doh(w, r)
		return
	}
	scheme, token, ok := strings.Cut(single(r.Header, "Authorization"), " ")
	p := s.api[digest([]byte(token))]
	if !ok || !strings.EqualFold(scheme, "Bearer") || !hexID.MatchString(token) || p.t == nil || time.Now().UnixMilli() >= p.t.config.ExpiresMS {
		w.Header().Set("WWW-Authenticate", "Bearer")
		reject(w, 401, "UNAUTHORIZED")
		return
	}
	if r.URL.RawQuery != "" {
		failure(w, ErrInvalid)
		return
	}
	if !p.write && r.Method != http.MethodGet {
		reject(w, 403, "FORBIDDEN")
		return
	}
	t := p.t
	switch r.URL.Path {
	case Path:
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			reject(w, 405, "METHOD_NOT_ALLOWED")
			return
		}
		typ, params, err := mime.ParseMediaType(single(r.Header, "Content-Type"))
		if err != nil || typ != "application/json" || params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8") {
			reject(w, 415, "EXPECTED_JSON")
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
		if len(raw) > maxBody {
			reject(w, 413, "REQUEST_TOO_LARGE")
			return
		}
		var request Request
		if err != nil || decode(raw, &request) != nil {
			failure(w, ErrInvalid)
			return
		}
		j, fresh, err := t.submit(single(r.Header, "Idempotency-Key"), request)
		if err != nil {
			failure(w, err)
			return
		}
		w.Header().Set("Location", Path+"/"+j.ID)
		if fresh {
			respond(w, 202, j.Receipt)
		} else {
			respond(w, 200, j.Receipt)
		}
		return
	case Path + "/active":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			reject(w, 405, "METHOD_NOT_ALLOWED")
			return
		}
		a := t.active.Load()
		if a == nil {
			failure(w, errMissing)
			return
		}
		respond(w, 200, map[string]any{"version": Version, "id": a.ID, "degraded_fallback_used": t.degraded()})
		return
	}
	suffix, ok := strings.CutPrefix(r.URL.Path, Path+"/")
	id, stream := strings.CutSuffix(suffix, "/events")
	if !ok || !hexID.MatchString(id) {
		failure(w, errMissing)
		return
	}
	if r.Method == http.MethodDelete && !stream {
		j, err := t.cancel(id)
		if err != nil {
			failure(w, err)
			return
		}
		respond(w, 200, j.Receipt)
		return
	}
	if r.Method != http.MethodGet {
		reject(w, 405, "METHOD_NOT_ALLOWED")
		return
	}
	if stream {
		t.stream(w, r, id)
		return
	}
	j, _, err := t.watch(id)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, j.Receipt)
}

func (t *tenant) stream(w http.ResponseWriter, r *http.Request, id string) {
	after := 0
	if len(r.Header.Values("Last-Event-ID")) > 0 {
		n, err := strconv.ParseUint(single(r.Header, "Last-Event-ID"), 10, 16)
		if err != nil {
			failure(w, ErrInvalid)
			return
		}
		after = int(n)
	}
	j, wake, err := t.watch(id)
	if err != nil {
		failure(w, err)
		return
	}
	if after > len(j.Events) {
		failure(w, errConflict)
		return
	}
	if after == len(j.Events) && j.done() {
		w.WriteHeader(204)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	ctrl := http.NewResponseController(w)
	// Bound idle connections for schedules far in the future. Clients can
	// reconnect with the last sequence number across a service restart.
	end := time.After(7 * time.Second)
	for time.Now().UnixMilli() < t.config.ExpiresMS {
		for _, e := range j.Events[after:] {
			data := encode(struct {
				ID      string `json:"id"`
				Version string `json:"version"`
				Transition
			}{id, Version, e})
			if _, err := fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", e.Sequence, EventType, data); err != nil {
				return
			}
			after = e.Sequence
		}
		if ctrl.Flush() != nil || j.done() {
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-end:
			return
		case <-wake:
		}
		j, wake, err = t.watch(id)
		if err != nil {
			return
		}
	}
}
