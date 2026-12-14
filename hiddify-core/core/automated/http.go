package automated

import (
	"context"
	"crypto/rand"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"
)

const maxBody = 4096

// Authenticate returns a trusted tenant and optional writer ID. A blank
// source grants read access to that tenant only.
type Authenticate func(token string) (tenant, source string, ok bool)

type handler struct {
	s    *Service
	auth Authenticate
}

func NewHandler(s *Service, auth Authenticate) http.Handler {
	return &handler{s, auth}
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.Path != Path && r.URL.Path != Path+"/events" {
		reject(w, 404, "NOT_FOUND")
		return
	}
	var tenant, source string
	var ok bool
	headers := r.Header.Values("Authorization")
	if h.auth != nil && len(headers) == 1 {
		scheme, token, cut := strings.Cut(headers[0], " ")
		if cut && strings.EqualFold(scheme, "Bearer") && validKey(token) && !strings.Contains(token, ",") {
			tenant, source, ok = h.auth(token)
		}
	}
	if !ok || !identifier.MatchString(tenant) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		reject(w, 401, "UNAUTHORIZED")
		return
	}

	if r.URL.Path == Path+"/events" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			reject(w, 405, "METHOD_NOT_ALLOWED")
			return
		}
		h.events(w, r, tenant)
		return
	}
	if r.URL.RawQuery != "" {
		reject(w, 400, "INVALID_QUERY")
		return
	}
	switch r.Method {
	case http.MethodGet:
		snap, err := h.s.Snapshot(tenant)
		if err != nil {
			fail(w, err)
			return
		}
		respond(w, http.StatusOK, snap)
	case http.MethodPost:
		if source == "" {
			reject(w, 403, "FORBIDDEN")
			return
		}
		h.submit(w, r, tenant, source)
	default:
		w.Header().Set("Allow", "GET, POST")
		reject(w, 405, "METHOD_NOT_ALLOWED")
	}
}

func (h *handler) submit(w http.ResponseWriter, r *http.Request, tenant, source string) {
	keys := r.Header.Values("Idempotency-Key")
	if len(keys) != 1 || !validKey(keys[0]) {
		reject(w, 400, "INVALID_IDEMPOTENCY_KEY")
		return
	}
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || len(r.Header.Values("Content-Type")) != 1 || media != "application/json" ||
		(params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8")) {
		reject(w, 415, "UNSUPPORTED_MEDIA_TYPE")
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if len(data) > maxBody {
		reject(w, 413, "REQUEST_TOO_LARGE")
		return
	}
	var u Update
	if err != nil || jsonv2.Unmarshal(data, &u, jsonv2.RejectUnknownMembers(true)) != nil {
		reject(w, 400, "INVALID_REQUEST")
		return
	}
	receipt, err := h.s.Apply(r.Context(), tenant, source, keys[0], u)
	if err != nil {
		fail(w, err)
		return
	}
	respond(w, http.StatusOK, receipt)
}

func respond(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrConflict):
		reject(w, 409, "CONFLICT")
	case errors.Is(err, ErrInvalid):
		reject(w, 400, "INVALID_REQUEST")
	case errors.Is(err, ErrBusy):
		reject(w, 429, "BUSY")
	default:
		reject(w, 503, "OWN28_PROVIDER_UNAVAILABLE")
	}
}

func reject(w http.ResponseWriter, status int, code string) {
	retry := status == 429 || status >= 500
	id := rand.Text()
	w.Header().Set("X-Correlation-ID", id)
	if retry {
		w.Header().Set("Retry-After", "1")
	}
	respond(w, status, map[string]any{
		"code": code, "correlation_id": id, "retryable": retry, "degraded_fallback_used": false,
	})
}

type frame struct {
	Event    string    `json:"event"`
	Version  string    `json:"version"`
	Snapshot *Snapshot `json:"snapshot,omitempty"`
	Delta    *Change   `json:"delta,omitempty"`
}

func cursor(raw string) (uint64, bool, error) {
	if raw == "" {
		return 0, false, nil
	}
	q, err := url.ParseQuery(raw)
	if err != nil || len(q) != 1 || len(q["after"]) != 1 {
		return 0, false, ErrInvalid
	}
	n, err := strconv.ParseUint(q.Get("after"), 10, 64)
	return n, true, err
}

func (s *Service) subscribe(tenant string, after uint64, wake chan struct{}) (*room, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.load(tenant)
	if err != nil {
		return nil, err
	}
	if after > r.current.Revision {
		return nil, ErrConflict
	}
	if len(r.listeners) >= maxSessions {
		return nil, ErrBusy
	}
	r.listeners[wake] = struct{}{}
	return r, nil
}

func (h *handler) events(w http.ResponseWriter, r *http.Request, tenant string) {
	after, resume, err := cursor(r.URL.RawQuery)
	if err != nil {
		reject(w, 400, "INVALID_CURSOR")
		return
	}
	// This endpoint is for authenticated native clients only.
	if len(r.Header.Values("Origin")) != 0 {
		reject(w, 403, "FORBIDDEN")
		return
	}
	s := h.s
	wake := make(chan struct{}, 1)
	room, err := s.subscribe(tenant, after, wake)
	if err != nil {
		fail(w, err)
		return
	}
	defer func() {
		s.mu.Lock()
		delete(room.listeners, wake)
		s.mu.Unlock()
	}()
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer conn.CloseNow()
	ctx := conn.CloseRead(r.Context())
	for {
		// Snapshot and published entries are immutable. No network operation
		// holds the service lock, including during initial catch-up.
		s.mu.Lock()
		current, base, tail := room.current, room.Base.Revision, room.Tail
		s.mu.Unlock()
		if !resume || after < base {
			if send(ctx, conn, frame{Snapshot: &current}) != nil {
				return
			}
		} else {
			for i := after - base; i < uint64(len(tail)); i++ {
				if send(ctx, conn, frame{Delta: &tail[i]}) != nil {
					return
				}
			}
		}
		after, resume = current.Revision, true
		select {
		case <-wake:
		case <-ctx.Done():
			return
		case <-s.done:
			return
		}
	}
}

func send(ctx context.Context, c *websocket.Conn, f frame) error {
	f.Event, f.Version = EventName, Version
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return c.Write(ctx, websocket.MessageBinary, data)
}
