package fleet

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/hiddify/hiddify-core/core/fleet/policy"
)

var jobID = regexp.MustCompile(`^[a-f0-9]{64}$`)
var keyPattern = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,128}$`)

type Problem struct {
	Code          string `json:"code"`
	Retryable     bool   `json:"retryable"`
	Degraded      bool   `json:"degraded_fallback_used"`
	CorrelationID string `json:"correlation_id"`
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(value)
}

func problem(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, Problem{Code: code, Retryable: status == 503, CorrelationID: w.Header().Get("X-Correlation-ID")})
}

func failure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errNotFound):
		problem(w, 404, "NOT_FOUND")
	case errors.Is(err, errForbidden):
		problem(w, 403, "FORBIDDEN")
	case errors.Is(err, errConflict):
		problem(w, 409, "ROLLOUT_CONFLICT")
	case errors.Is(err, errCorrupt):
		problem(w, 500, "INVALID_CHECKPOINT")
	default:
		problem(w, 503, "R28_PROVIDER_UNAVAILABLE")
	}
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Correlation-ID", rand.Text())
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	p := s.credentials[digest([]byte(token))]
	if !ok || len(r.Header.Values("Authorization")) != 1 || len(token) < 32 || len(token) > 128 || p.tenant == nil {
		w.Header().Set("WWW-Authenticate", "Bearer")
		problem(w, 401, "UNAUTHENTICATED")
		return
	}
	if r.URL.RawQuery != "" || r.URL.RawPath != "" {
		problem(w, 400, "UNEXPECTED_PARAMETERS")
		return
	}
	if r.URL.Path == Path+"/policy" && r.Method == http.MethodGet && p.device != "" {
		doc, err := s.current(p)
		if err != nil {
			failure(w, err)
			return
		}
		writeJSON(w, 200, doc)
		return
	}
	if p.device != "" {
		failure(w, errForbidden)
		return
	}
	if r.URL.Path == Path && r.Method == http.MethodPost {
		s.publish(w, r, p.tenant)
		return
	}
	id, stream := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, Path+"/"), "/events")
	if r.Method != http.MethodGet || !jobID.MatchString(id) {
		failure(w, errNotFound)
		return
	}
	j, err := s.lookup(p.tenant, id)
	if err != nil {
		failure(w, err)
		return
	}
	if !stream {
		// Only the bound device can retrieve the signed policy, after a fresh health check.
		j.Document = nil
		writeJSON(w, 200, j)
		return
	}
	s.stream(w, r, p.tenant, j)
}

func (s *Service) publish(w http.ResponseWriter, r *http.Request, a *account) {
	key := r.Header.Get("Idempotency-Key")
	if !keyPattern.MatchString(key) || len(r.Header.Values("Idempotency-Key")) != 1 {
		problem(w, 400, "INVALID_IDEMPOTENCY_KEY")
		return
	}
	if kind, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); kind != "application/json" {
		problem(w, 415, "EXPECTED_JSON")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, policy.MaxSize))
	if err != nil {
		problem(w, 413, "INVALID_BODY")
		return
	}
	var request policy.Request
	if policy.Decode(body, &request) != nil || !request.Valid() {
		problem(w, 400, "INVALID_POLICY")
		return
	}
	if s.failed.Load() {
		failure(w, errors.New("worker unavailable"))
		return
	}
	j, created, err := s.submit(a, key, request)
	if err != nil {
		failure(w, err)
		return
	}
	j.Document = nil
	w.Header().Set("Location", Path+"/"+j.ID)
	if created {
		writeJSON(w, 202, j)
	} else {
		writeJSON(w, 200, j)
	}
}

// Stream durable transitions including those written before the subscription.
// A slow reader never holds a DB transaction or blocks publication.
func (s *Service) stream(w http.ResponseWriter, r *http.Request, a *account, j Job) {
	after := 0
	if raw := r.Header.Get("Last-Event-ID"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 || n > len(j.Events) {
			problem(w, 400, "INVALID_CURSOR")
			return
		}
		after = n
	}
	if j.terminal() && after == len(j.Events) {
		w.WriteHeader(204)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		for _, event := range j.Events[after:] {
			data, _ := json.Marshal(event)
			if _, err := fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", event.Sequence, policy.EventType, data); err != nil {
				return
			}
			after = event.Sequence
		}
		if http.NewResponseController(w).Flush() != nil || j.terminal() {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			next, err := s.lookup(a, j.ID)
			if err != nil || len(next.Events) < after {
				return
			}
			j = next
		}
	}
}
