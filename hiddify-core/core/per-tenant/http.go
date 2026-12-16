package meter

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func respond(w http.ResponseWriter, code int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(encode(data))
}

func reject(w http.ResponseWriter, status int, code string) {
	id := rand.Text()
	w.Header().Set("X-Correlation-ID", id)
	retry := status >= 500
	if retry {
		w.Header().Set("Retry-After", "1")
	}
	respond(w, status, map[string]any{"code": code, "retryable": retry, "correlation_id": id,
		"allowed": false, "degraded_fallback_used": retry})
}

func failure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errConflict):
		reject(w, 409, "CONFLICT")
	case errors.Is(err, errInvalid):
		reject(w, 400, "INVALID_INPUT")
	case errors.Is(err, errSignature):
		reject(w, 403, "UNTRUSTED_POLICY")
	default:
		reject(w, 503, "OWN28_PROVIDER_UNAVAILABLE")
	}
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	p, ok := s.authenticate(r.Header.Values("Authorization"))
	if !ok {
		w.Header().Set("WWW-Authenticate", "Bearer")
		reject(w, 401, "UNAUTHORIZED")
		return
	}
	if r.URL.RawQuery != "" {
		reject(w, 400, "INVALID_QUERY")
		return
	}
	l := p.ledger
	switch {
	case r.Method == "POST" && (r.URL.Path == Path || r.URL.Path == Path+"/policy"):
		policy := r.URL.Path == Path+"/policy"
		if policy && p.role != "admin" || !policy && p.role != "reporter" {
			reject(w, 403, "FORBIDDEN")
			return
		}
		submit(w, r, l, policy)
	case r.Method == "GET" && r.URL.Path == Path:
		d, h, err := l.check(0)
		if err != nil {
			failure(w, err)
			return
		}
		respond(w, 200, struct {
			Version string `json:"version"`
			head
			Decision
		}{Version, h, d})
	case r.Method == "GET" && r.URL.Path == Path+"/audit":
		if p.role != "admin" {
			reject(w, 403, "FORBIDDEN")
			return
		}
		h, err := l.verify()
		if err != nil {
			failure(w, err)
			return
		}
		respond(w, 200, h)
	case r.Method == "GET" && r.URL.Path == Path+"/events":
		s.events(w, r, l)
	case r.Method == "GET" && strings.HasPrefix(r.URL.Path, Path+"/receipts/"):
		id := strings.TrimPrefix(r.URL.Path, Path+"/receipts/")
		if !hexID.MatchString(id) {
			reject(w, 404, "NOT_FOUND")
			return
		}
		l.mu.Lock()
		event, err := l.receipt(id)
		l.mu.Unlock()
		if err != nil {
			failure(w, err)
			return
		}
		if event.Sequence == 0 {
			reject(w, 404, "NOT_FOUND")
			return
		}
		respond(w, 200, event)
	case r.URL.Path == Path || r.URL.Path == Path+"/policy" || r.URL.Path == Path+"/events" || r.URL.Path == Path+"/audit":
		reject(w, 405, "METHOD_NOT_ALLOWED")
	default:
		reject(w, 404, "NOT_FOUND")
	}
}

func single(h http.Header, name string) string {
	values := h.Values(name)
	if len(values) != 1 {
		return ""
	}
	return values[0]
}

func validKey(key string) bool {
	if len(key) == 0 || len(key) > 128 {
		return false
	}
	for _, c := range key {
		if c < '!' || c > '~' || c == ',' {
			return false
		}
	}
	return true
}

func submit(w http.ResponseWriter, r *http.Request, l *ledger, policy bool) {
	key := single(r.Header, "Idempotency-Key")
	if !validKey(key) {
		reject(w, 400, "INVALID_IDEMPOTENCY_KEY")
		return
	}
	media, params, err := mime.ParseMediaType(single(r.Header, "Content-Type"))
	if err != nil || media != "application/json" || params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8") {
		reject(w, 415, "UNSUPPORTED_MEDIA_TYPE")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if len(raw) > maxBody {
		reject(w, 413, "REQUEST_TOO_LARGE")
		return
	}
	if err != nil {
		failure(w, errInvalid)
		return
	}
	var m mutation
	if policy {
		m.Policy = &signedPolicy{raw, single(r.Header, "X-Policy-SHA256"), single(r.Header, "X-Policy-Signature")}
	} else {
		sample, err := parseSample(raw)
		if err != nil {
			failure(w, err)
			return
		}
		m.Reading = &sample
	}
	event, fresh, err := l.apply(key, m)
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Location", Path+"/receipts/"+event.ID)
	if fresh {
		respond(w, 201, event)
	} else {
		respond(w, 200, event)
	}
}

func (s *Service) events(w http.ResponseWriter, r *http.Request, l *ledger) {
	var after uint64
	if len(r.Header.Values("Last-Event-ID")) != 0 {
		n, err := strconv.ParseUint(single(r.Header, "Last-Event-ID"), 10, 64)
		if err != nil {
			reject(w, 400, "INVALID_CURSOR")
			return
		}
		after = n
	}
	event, wake, err := l.next(after)
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	ctrl := http.NewResponseController(w)
	// The listener's per-request deadline must not expire between events.
	// Bound each actual write independently below.
	_ = ctrl.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if ctrl.Flush() != nil {
		return
	}
	for {
		if wake != nil {
			_ = ctrl.SetWriteDeadline(time.Time{})
			select {
			case <-r.Context().Done():
				return
			case <-s.done:
				return
			case <-wake:
			}
		} else {
			_ = ctrl.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, err := fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", event.Sequence, EventName, encode(event)); err != nil {
				return
			}
			if ctrl.Flush() != nil {
				return
			}
			after = event.Sequence
		}
		event, wake, err = l.next(after)
		if err != nil {
			return
		}
	}
}
