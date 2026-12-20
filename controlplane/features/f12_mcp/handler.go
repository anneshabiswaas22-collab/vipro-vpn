package f12mcp

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
)

const (
	CanonicalRoute = "/api/v2/vipro_vpn/typed-mcp-server-tool-schema-contract"
	AliasRoute     = "/api/v2/vipro_vpn/f12/mcp-invocations"
)

// Handler exposes the authenticated, rate-limited, idempotent HTTP endpoints for R28-F12.
type Handler struct {
	svc     *Service
	repo    *Repository
	guard   *auth.Guard
	idem    *idempotency.Store
	limiter *ratelimit.Limiter
}

// NewHandler constructs an HTTP handler for R28-F12.
func NewHandler(svc *Service, repo *Repository, guard *auth.Guard, idem *idempotency.Store, limiter *ratelimit.Limiter) *Handler {
	if limiter == nil {
		limiter = ratelimit.NewLimiter(20, 40)
	}
	return &Handler{svc: svc, repo: repo, guard: guard, idem: idem, limiter: limiter}
}

// Register mounts both canonical and alias routes on mux.
func (h *Handler) Register(mux *http.ServeMux) {
	protected := h.guard.Middleware([]string{"admin", "operator", "viewer"}, http.HandlerFunc(h.serveHTTP))
	mux.Handle(CanonicalRoute, protected)
	mux.Handle(CanonicalRoute+"/", protected)
	mux.Handle(AliasRoute, protected)
	mux.Handle(AliasRoute+"/", protected)
}

func (h *Handler) serveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")

	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHENTICATED", "missing principal")
		return
	}

	if requestedTenant := strings.TrimSpace(r.URL.Query().Get("tenant_id")); requestedTenant != "" {
		if err := auth.EnforceTenant(p, requestedTenant); err != nil {
			auth.WriteJSONError(w, http.StatusForbidden, "TENANT_MISMATCH", "cross-tenant access denied")
			return
		}
	}

	if allowed, retryAfter := h.limiter.Allow(p.TenantID); !allowed {
		w.Header().Set("Retry-After", retryAfter.String())
		auth.WriteJSONError(w, http.StatusTooManyRequests, "RATE_LIMITED", "tenant rate limit exceeded")
		return
	}

	switch r.Method {
	case http.MethodGet:
		h.handleList(w, p)
	case http.MethodPost:
		if !p.HasRole("admin", "operator") {
			auth.WriteJSONError(w, http.StatusForbidden, "FORBIDDEN_ROLE", "operator or admin role required")
			return
		}
		h.handleInvoke(w, r, p)
	case http.MethodPatch:
		if !p.HasRole("admin") {
			auth.WriteJSONError(w, http.StatusForbidden, "FORBIDDEN_ROLE", "admin role required for approval")
			return
		}
		h.handleApprove(w, r, p)
	case http.MethodDelete:
		if !p.HasRole("admin") {
			auth.WriteJSONError(w, http.StatusForbidden, "FORBIDDEN_ROLE", "admin role required for delete")
			return
		}
		h.handleDelete(w, r, p)
	default:
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
	}
}

func (h *Handler) handleList(w http.ResponseWriter, p auth.Principal) {
	items, err := h.repo.ListByTenant(p.TenantID)
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", err.Error())
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"feature_id": "R28-F12",
		"event_type": CloudEventType,
		"tenant_id":  p.TenantID,
		"items":      items,
	})
}

func (h *Handler) handleInvoke(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil || len(body) == 0 {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PAYLOAD", "request body is required")
		return
	}

	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idemKey != "" && h.idem != nil {
		rec, hit, err := h.idem.Lookup(p.TenantID, "r28-f12", idemKey, body)
		if errors.Is(err, idempotency.ErrConflict) {
			auth.WriteJSONError(w, http.StatusConflict, "IDEMPOTENCY_CONFLICT", err.Error())
			return
		}
		if err != nil {
			auth.WriteJSONError(w, http.StatusInternalServerError, "IDEMPOTENCY_ERROR", err.Error())
			return
		}
		if hit {
			w.WriteHeader(rec.StatusCode)
			_, _ = w.Write(rec.ResponseBody)
			return
		}
	}

	var req InvokeRequest
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "SCHEMA_VALIDATION_FAILED", err.Error())
		return
	}

	inv, err := h.svc.Invoke(r.Context(), p.TenantID, p.ActorID, req)
	if err != nil {
		switch {
		case errors.Is(err, ErrUnknownTool), errors.Is(err, ErrSchemaValidation):
			auth.WriteJSONError(w, http.StatusBadRequest, "SCHEMA_VALIDATION_FAILED", err.Error())
		case errors.Is(err, ErrInvalidCapability):
			auth.WriteJSONError(w, http.StatusForbidden, "INVALID_CAPABILITY", err.Error())
		case errors.Is(err, ErrVersionConflict), errors.Is(err, ErrAlreadyDeleted):
			auth.WriteJSONError(w, http.StatusConflict, "CONFLICT", err.Error())
		default:
			auth.WriteJSONError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		}
		return
	}

	respBytes, _ := json.Marshal(map[string]any{
		"feature_id": "R28-F12",
		"event_type": CloudEventType,
		"invocation": inv,
	})
	if idemKey != "" && h.idem != nil {
		_ = h.idem.Save(p.TenantID, "r28-f12", idemKey, body, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(respBytes)
}

type approvalDecisionRequest struct {
	InvocationID string `json:"invocation_id"`
	Version      int64  `json:"version"`
	Approve      bool   `json:"approve"`
}

func (h *Handler) handleApprove(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	var req approvalDecisionRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<16))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || req.InvocationID == "" || req.Version <= 0 {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PAYLOAD", "invocation_id and positive version are required")
		return
	}
	updated, err := h.svc.DecideApproval(p.TenantID, req.InvocationID, p.ActorID, req.Version, req.Approve)
	if err != nil {
		switch {
		case errors.Is(err, ErrNotFound):
			auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		case errors.Is(err, ErrVersionConflict), errors.Is(err, ErrAlreadyDeleted):
			auth.WriteJSONError(w, http.StatusConflict, "VERSION_CONFLICT", err.Error())
		case errors.Is(err, ErrInvalidTransition):
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_TRANSITION", err.Error())
		default:
			auth.WriteJSONError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		}
		return
	}
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{"invocation": updated})
}

func (h *Handler) handleDelete(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	id := strings.TrimSpace(r.URL.Query().Get("invocation_id"))
	if id == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PAYLOAD", "invocation_id query parameter is required")
		return
	}
	if err := h.repo.SoftDelete(p.TenantID, id); err != nil {
		if errors.Is(err, ErrNotFound) {
			auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", err.Error())
		return
	}
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{"deleted": true, "invocation_id": id})
}
