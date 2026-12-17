package hybrid

import (
	"crypto/rand"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
)

func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(encode(v))
}

func reject(w http.ResponseWriter, status int, code string) {
	id := rand.Text()
	retry := status == 429 || status >= 500
	w.Header().Set("X-Correlation-ID", id)
	if retry {
		w.Header().Set("Retry-After", "1")
	}
	respond(w, status, map[string]any{"code": code, "retryable": retry, "correlation_id": id, "degraded_fallback_used": false})
}

func failure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrInvalid):
		reject(w, 400, "INVALID_QUERY")
	case errors.Is(err, errMissing):
		reject(w, 404, "NOT_FOUND")
	case errors.Is(err, errConflict):
		reject(w, 409, "CONFLICT")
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

func (s *Service) rest(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	r := s.authenticate(req.Header.Values("Authorization"))
	if r == nil {
		w.Header().Set("WWW-Authenticate", "Bearer")
		reject(w, 401, "UNAUTHORIZED")
		return
	}
	if req.URL.RawQuery != "" {
		failure(w, ErrInvalid)
		return
	}
	path := req.URL.Path
	if path == Path || path == Path+"/graphql" {
		if req.Method != "POST" {
			w.Header().Set("Allow", "POST")
			reject(w, 405, "METHOD_NOT_ALLOWED")
			return
		}
		media, params, err := mime.ParseMediaType(single(req.Header, "Content-Type"))
		if err != nil || media != "application/json" || params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8") {
			reject(w, 415, "UNSUPPORTED_MEDIA_TYPE")
			return
		}
		const maxBody = 8192
		raw, err := io.ReadAll(io.LimitReader(req.Body, maxBody+1))
		if len(raw) > maxBody {
			reject(w, 413, "REQUEST_TOO_LARGE")
			return
		}
		if err != nil {
			failure(w, ErrInvalid)
			return
		}
		if path == Path+"/graphql" {
			s.graph(w, req, r, raw)
			return
		}
		var q Query
		if jsonv2.Unmarshal(raw, &q, jsonv2.RejectUnknownMembers(true)) != nil {
			failure(w, ErrInvalid)
			return
		}
		job, fresh, err := s.submit(r, single(req.Header, "Idempotency-Key"), q)
		if err != nil {
			failure(w, err)
			return
		}
		w.Header().Set("Location", Path+"/"+job.ID)
		if fresh {
			respond(w, 202, job)
		} else {
			respond(w, 200, job)
		}
		return
	}
	suffix, ok := strings.CutPrefix(path, Path+"/")
	id, stream := strings.CutSuffix(suffix, "/events")
	if !ok || !hexID.MatchString(id) {
		failure(w, errMissing)
		return
	}
	if req.Method != "GET" {
		w.Header().Set("Allow", "GET")
		reject(w, 405, "METHOD_NOT_ALLOWED")
		return
	}
	if stream {
		s.stream(w, req, r, id)
		return
	}
	job, _, err := s.watch(r, id)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, job)
}

func (s *Service) stream(w http.ResponseWriter, req *http.Request, r *reader, id string) {
	after := 0
	if len(req.Header.Values("Last-Event-ID")) > 0 {
		n, err := strconv.ParseUint(single(req.Header, "Last-Event-ID"), 10, 8)
		if err != nil {
			failure(w, ErrInvalid)
			return
		}
		after = int(n)
	}
	j, wake, err := s.watch(r, id)
	if err != nil {
		failure(w, err)
		return
	}
	if after > len(j.Events) {
		failure(w, errConflict)
		return
	}
	if after == len(j.Events) && wake == nil {
		w.WriteHeader(204)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	ctrl := http.NewResponseController(w)
	for {
		for _, event := range j.Events[after:] {
			if _, err := fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", event.Sequence, EventName, encode(event)); err != nil {
				return
			}
			if ctrl.Flush() != nil {
				return
			}
			after = event.Sequence
		}
		if wake == nil || j.Page != nil {
			return
		}
		select {
		case <-req.Context().Done():
			return
		case <-s.ctx.Done():
			return
		case <-wake:
		}
		j, wake, err = s.watch(r, id)
		if err != nil || s.authenticate(req.Header.Values("Authorization")) == nil {
			return
		}
	}
}
