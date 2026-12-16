package dedicated

import (
	"context"
	"crypto/rand"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(encode(v))
}

func reject(w http.ResponseWriter, status int, code string) {
	retryable := status == 429 || status >= 500
	id := rand.Text()
	w.Header().Set("X-Correlation-ID", id)
	if retryable {
		w.Header().Set("Retry-After", "1")
	}
	respond(w, status, map[string]any{"code": code, "retryable": retryable, "degraded_fallback_used": false, "correlation_id": id})
}

func fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrInvalid):
		reject(w, 400, "INVALID_REPORT")
	case errors.Is(err, errMissing):
		reject(w, 404, "NOT_FOUND")
	case errors.Is(err, errConflict):
		reject(w, 409, "IDEMPOTENCY_CONFLICT")
	case errors.Is(err, errBusy):
		reject(w, 429, "BUSY")
	default:
		reject(w, 503, "OWN28_PROVIDER_UNAVAILABLE")
	}
}

func single(h http.Header, name string) string {
	values := h.Values(name)
	if len(values) != 1 {
		return ""
	}
	return values[0]
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	scheme, token, ok := strings.Cut(single(r.Header, "Authorization"), " ")
	p, allowed := s.catalog.grants[digest([]byte(token))]
	if !ok || !strings.EqualFold(scheme, "Bearer") || !hexID.MatchString(token) || !allowed {
		w.Header().Set("WWW-Authenticate", "Bearer")
		reject(w, 401, "UNAUTHORIZED")
		return
	}
	if r.URL.RawQuery != "" {
		reject(w, 400, "INVALID_QUERY")
		return
	}
	if r.URL.Path == Path {
		if r.Method != "POST" {
			w.Header().Set("Allow", "POST")
			reject(w, 405, "METHOD_NOT_ALLOWED")
			return
		}
		if !p.write {
			reject(w, 403, "FORBIDDEN")
			return
		}
		s.post(w, r, p.tenant)
		return
	}
	suffix, found := strings.CutPrefix(r.URL.Path, Path+"/")
	id, events := strings.CutSuffix(suffix, "/events")
	if !found || suffix != "schema" && !hexID.MatchString(id) {
		fail(w, errMissing)
		return
	}
	if r.Method != "GET" {
		w.Header().Set("Allow", "GET")
		reject(w, 405, "METHOD_NOT_ALLOWED")
		return
	}
	if suffix == "schema" {
		respond(w, 200, reportSchema())
		return
	}
	key := jobKey{p.tenant, id}
	if events {
		s.stream(w, r, key)
		return
	}
	job, _, err := s.watch(key)
	if err != nil {
		fail(w, err)
		return
	}
	sendJob(w, 200, job)
}

func sendJob(w http.ResponseWriter, status int, r record) {
	respond(w, status, struct {
		Event
		Webhook string `json:"webhook"`
	}{r.last(), r.Webhook})
}

func (s *Service) post(w http.ResponseWriter, r *http.Request, tenant string) {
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
	const limit = 4096
	raw, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if len(raw) > limit {
		reject(w, 413, "REQUEST_TOO_LARGE")
		return
	}
	var input Report
	if err != nil || json.Unmarshal(raw, &input, json.RejectUnknownMembers(true)) != nil {
		fail(w, ErrInvalid)
		return
	}
	job, fresh, err := s.submit(tenant, key, input)
	if err != nil {
		fail(w, err)
		return
	}
	w.Header().Set("Location", Path+"/"+job.last().ID)
	if fresh {
		sendJob(w, 202, job)
	} else {
		sendJob(w, 200, job)
	}
}

func validKey(key string) bool {
	if len(key) == 0 || len(key) > 128 {
		return false
	}
	for _, r := range key {
		if r < '!' || r > '~' || r == ',' {
			return false
		}
	}
	return true
}

func (s *Service) stream(w http.ResponseWriter, r *http.Request, k jobKey) {
	after := 0
	if len(r.Header.Values("Last-Event-ID")) != 0 {
		n, err := strconv.ParseUint(single(r.Header, "Last-Event-ID"), 10, 8)
		if err != nil || n > uint64(len(stages)) {
			reject(w, 400, "INVALID_CURSOR")
			return
		}
		after = int(n)
	}
	job, wake, err := s.watch(k)
	if err != nil {
		fail(w, err)
		return
	}
	if after > len(job.Events) {
		reject(w, 409, "FUTURE_CURSOR")
		return
	}
	if after == len(stages) {
		w.WriteHeader(204)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	w.Header().Set("Content-Type", "text/event-stream")
	controller := http.NewResponseController(w)
	for {
		for _, event := range job.Events[after:] {
			if _, err := fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", event.Sequence, event.Event, encode(event)); err != nil {
				return
			}
			if controller.Flush() != nil {
				return
			}
			after = event.Sequence
		}
		if after == len(stages) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-s.ctx.Done():
			return
		case <-wake:
		}
		job, wake, err = s.watch(k)
		if err != nil {
			return
		}
	}
}
