// Package f16sdk implements R28-F16: Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs.
package f16sdk

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	vcrypto "github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	bolt "go.etcd.io/bbolt"
)

const (
	grantsBucket   = "vipro_vpn_api_key_grants_f16"
	CanonicalRoute = "/api/v2/vipro_vpn/frozen-v1-0-openapi-grpc-typed-client-sdks"
	AliasRoute     = "/api/v2/vipro_vpn/f16/api-key-grants"
	CloudEventType = "com.aether.r28.frozen_v1_0_openapi_grpc_typed_client_sdks.v1"
	FrozenVersion  = "1.0.0"
)

var (
	ErrNotFound        = errors.New("f16: api key grant not found")
	ErrVersionConflict = errors.New("f16: optimistic lock version conflict")
	ErrAlreadyDeleted  = errors.New("f16: api key grant was soft-deleted and cannot be resurrected")
	ErrInvalidScope    = errors.New("f16: invalid or unsupported SDK scope")
)

var allowedScopes = map[string]bool{
	"vpn:read":       true,
	"vpn:connect":    true,
	"policy:read":    true,
	"policy:write":   true,
	"telemetry:read": true,
	"sdk:download":   true,
}

// APIKeyGrant is persisted in bbolt (never stores plaintext raw key).
type APIKeyGrant struct {
	GrantID           string    `json:"grant_id"`
	TenantID          string    `json:"tenant_id"`
	ActorID           string    `json:"actor_id"`
	Label             string    `json:"label"`
	KeyPrefix         string    `json:"key_prefix"`
	KeySHA256         string    `json:"key_sha256"`
	Scopes            []string  `json:"scopes"`
	SDKVersion        string    `json:"sdk_version"`
	ContractSHA256    string    `json:"contract_sha256"`
	ManifestSignature string    `json:"manifest_signature"`
	Revoked           bool      `json:"revoked"`
	Version           int64     `json:"version"`
	DeletedAt         string    `json:"deleted_at,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// Repository provides real ACID bbolt persistence for F16 grants.
type Repository struct {
	db *bolt.DB
}

func NewRepository(db *bolt.DB) (*Repository, error) {
	if db == nil {
		return nil, errors.New("f16: db is required")
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists([]byte(grantsBucket))
		return err
	}); err != nil {
		return nil, err
	}
	return &Repository{db: db}, nil
}

func grantKey(tenantID, grantID string) []byte {
	return []byte(fmt.Sprintf("%s\x00%s", tenantID, grantID))
}

func (r *Repository) Create(g APIKeyGrant) (APIKeyGrant, error) {
	now := time.Now().UTC()
	g.CreatedAt = now
	g.UpdatedAt = now
	if g.Version <= 0 {
		g.Version = 1
	}
	err := r.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(grantsBucket))
		k := grantKey(g.TenantID, g.GrantID)
		if existingRaw := b.Get(k); existingRaw != nil {
			var existing APIKeyGrant
			if err := json.Unmarshal(existingRaw, &existing); err == nil && existing.DeletedAt != "" {
				return ErrAlreadyDeleted
			}
			return ErrVersionConflict
		}
		raw, err := json.Marshal(g)
		if err != nil {
			return err
		}
		return b.Put(k, raw)
	})
	return g, err
}

func (r *Repository) ListByTenant(tenantID string) ([]APIKeyGrant, error) {
	prefix := []byte(tenantID + "\x00")
	items := make([]APIKeyGrant, 0)
	err := r.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket([]byte(grantsBucket)).Cursor()
		for k, v := c.Seek(prefix); k != nil && len(k) >= len(prefix) && string(k[:len(prefix)]) == string(prefix); k, v = c.Next() {
			var g APIKeyGrant
			if err := json.Unmarshal(v, &g); err != nil {
				return err
			}
			if g.DeletedAt == "" {
				items = append(items, g)
			}
		}
		return nil
	})
	return items, err
}

func (r *Repository) RevokeWithVersion(tenantID, grantID string, expectedVersion int64) (APIKeyGrant, error) {
	var g APIKeyGrant
	err := r.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(grantsBucket))
		k := grantKey(tenantID, grantID)
		raw := b.Get(k)
		if raw == nil {
			return ErrNotFound
		}
		if err := json.Unmarshal(raw, &g); err != nil {
			return err
		}
		if g.DeletedAt != "" {
			return ErrAlreadyDeleted
		}
		if g.Version != expectedVersion {
			return ErrVersionConflict
		}
		g.Revoked = true
		g.DeletedAt = time.Now().UTC().Format(time.RFC3339Nano)
		g.Version++
		g.UpdatedAt = time.Now().UTC()
		out, err := json.Marshal(g)
		if err != nil {
			return err
		}
		return b.Put(k, out)
	})
	return g, err
}

// Service manages frozen v1.0 contract digests, Ed25519 manifest signing, and API key grants.
type Service struct {
	repo           *Repository
	edPub          ed25519.PublicKey
	edPriv         ed25519.PrivateKey
	contractDigest string
}

func NewService(repo *Repository) (*Service, error) {
	pub, priv, err := vcrypto.GenerateEd25519KeyPair()
	if err != nil {
		return nil, err
	}
	frozenContract := `{"openapi":"3.1.0","info":{"title":"Vipro VPN Control Plane","version":"1.0.0"},"grpc":"hcore.v2.CoreService"}`
	return &Service{
		repo:           repo,
		edPub:          pub,
		edPriv:         priv,
		contractDigest: vcrypto.SHA256Hex([]byte(frozenContract)),
	}, nil
}

// PublicKey returns the Ed25519 public key used to verify signed SDK manifests.
func (s *Service) PublicKey() ed25519.PublicKey {
	return s.edPub
}

// ContractDigest returns the pinned SHA-256 digest of the frozen v1.0 OpenAPI/gRPC contract.
func (s *Service) ContractDigest() string {
	return s.contractDigest
}

// CreateGrantRequest is the validated payload to mint a new scoped API key grant.
type CreateGrantRequest struct {
	GrantID string   `json:"grant_id"`
	Label   string   `json:"label"`
	Scopes  []string `json:"scopes"`
}

// CreateGrant mints a cryptographically random key, stores only its SHA-256 digest,
// and signs the frozen v1.0 SDK manifest with Ed25519.
func (s *Service) CreateGrant(tenantID, actorID string, req CreateGrantRequest) (APIKeyGrant, string, error) {
	label := strings.TrimSpace(req.Label)
	if label == "" || len(req.Scopes) == 0 {
		return APIKeyGrant{}, "", ErrInvalidScope
	}
	scopes := make([]string, 0, len(req.Scopes))
	seen := make(map[string]bool)
	for _, sc := range req.Scopes {
		sc = strings.TrimSpace(sc)
		if !allowedScopes[sc] {
			return APIKeyGrant{}, "", fmt.Errorf("%w: %s", ErrInvalidScope, sc)
		}
		if !seen[sc] {
			seen[sc] = true
			scopes = append(scopes, sc)
		}
	}
	sort.Strings(scopes)

	var randBytes [24]byte
	if _, err := io.ReadFull(rand.Reader, randBytes[:]); err != nil {
		return APIKeyGrant{}, "", err
	}
	rawKey := "vipro_sdk_v1_" + hex.EncodeToString(randBytes[:])
	grantID := strings.TrimSpace(req.GrantID)
	if grantID == "" {
		grantID = "grt-" + vcrypto.SHA256Hex([]byte(tenantID + rawKey))[:16]
	}

	manifestPayload := fmt.Sprintf("%s|%s|%s|%s", tenantID, grantID, FrozenVersion, s.contractDigest)
	sig := vcrypto.SignEd25519(s.edPriv, []byte(manifestPayload))

	grant := APIKeyGrant{
		GrantID:           grantID,
		TenantID:          tenantID,
		ActorID:           actorID,
		Label:             label,
		KeyPrefix:         rawKey[:18],
		KeySHA256:         vcrypto.SHA256Hex([]byte(rawKey)),
		Scopes:            scopes,
		SDKVersion:        FrozenVersion,
		ContractSHA256:    s.contractDigest,
		ManifestSignature: sig,
		Revoked:           false,
		Version:           1,
	}
	saved, err := s.repo.Create(grant)
	if err != nil {
		return APIKeyGrant{}, "", err
	}
	return saved, rawKey, nil
}

// VerifyManifestSignature verifies an APIKeyGrant's Ed25519 SDK manifest signature.
func (s *Service) VerifyManifestSignature(g APIKeyGrant) bool {
	manifestPayload := fmt.Sprintf("%s|%s|%s|%s", g.TenantID, g.GrantID, g.SDKVersion, g.ContractSHA256)
	return vcrypto.VerifyEd25519(s.edPub, []byte(manifestPayload), g.ManifestSignature)
}

// Handler exposes the authenticated, rate-limited, idempotent HTTP endpoints for R28-F16.
type Handler struct {
	svc     *Service
	repo    *Repository
	guard   *auth.Guard
	idem    *idempotency.Store
	limiter *ratelimit.Limiter
}

func NewHandler(svc *Service, repo *Repository, guard *auth.Guard, idem *idempotency.Store, limiter *ratelimit.Limiter) *Handler {
	if limiter == nil {
		limiter = ratelimit.NewLimiter(20, 40)
	}
	return &Handler{svc: svc, repo: repo, guard: guard, idem: idem, limiter: limiter}
}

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
		items, err := h.repo.ListByTenant(p.TenantID)
		if err != nil {
			auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", err.Error())
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"feature_id":      "R28-F16",
			"event_type":      CloudEventType,
			"sdk_version":     FrozenVersion,
			"contract_sha256": h.svc.ContractDigest(),
			"items":           items,
		})
	case http.MethodPost:
		if !p.HasRole("admin", "operator") {
			auth.WriteJSONError(w, http.StatusForbidden, "FORBIDDEN_ROLE", "operator or admin role required")
			return
		}
		h.handleCreate(w, r, p)
	case http.MethodDelete:
		if !p.HasRole("admin") {
			auth.WriteJSONError(w, http.StatusForbidden, "FORBIDDEN_ROLE", "admin role required")
			return
		}
		h.handleRevoke(w, r, p)
	default:
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
	}
}

func (h *Handler) handleCreate(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil || len(body) == 0 {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PAYLOAD", "request body is required")
		return
	}
	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idemKey != "" && h.idem != nil {
		rec, hit, err := h.idem.Lookup(p.TenantID, "r28-f16", idemKey, body)
		if errors.Is(err, idempotency.ErrConflict) {
			auth.WriteJSONError(w, http.StatusConflict, "IDEMPOTENCY_CONFLICT", err.Error())
			return
		}
		if hit {
			w.WriteHeader(rec.StatusCode)
			_, _ = w.Write(rec.ResponseBody)
			return
		}
	}

	var req CreateGrantRequest
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "SCHEMA_VALIDATION_FAILED", err.Error())
		return
	}
	grant, rawKey, err := h.svc.CreateGrant(p.TenantID, p.ActorID, req)
	if err != nil {
		switch {
		case errors.Is(err, ErrInvalidScope):
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_SCOPE", err.Error())
		case errors.Is(err, ErrVersionConflict), errors.Is(err, ErrAlreadyDeleted):
			auth.WriteJSONError(w, http.StatusConflict, "CONFLICT", err.Error())
		default:
			auth.WriteJSONError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		}
		return
	}

	// Store redacted replay payload (never persist plaintext rawKey in idempotency store).
	redactedResp, _ := json.Marshal(map[string]any{
		"feature_id": "R28-F16",
		"grant":      grant,
	})
	if idemKey != "" && h.idem != nil {
		_ = h.idem.Save(p.TenantID, "r28-f16", idemKey, body, http.StatusCreated, redactedResp, idempotency.DefaultTTL)
	}

	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"feature_id":   "R28-F16",
		"grant":        grant,
		"one_time_key": rawKey,
	})
}

type revokeRequest struct {
	GrantID string `json:"grant_id"`
	Version int64  `json:"version"`
}

func (h *Handler) handleRevoke(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	var req revokeRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<16))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || req.GrantID == "" || req.Version <= 0 {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PAYLOAD", "grant_id and positive version are required")
		return
	}
	updated, err := h.repo.RevokeWithVersion(p.TenantID, req.GrantID, req.Version)
	if err != nil {
		switch {
		case errors.Is(err, ErrNotFound):
			auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		case errors.Is(err, ErrVersionConflict), errors.Is(err, ErrAlreadyDeleted):
			auth.WriteJSONError(w, http.StatusConflict, "VERSION_CONFLICT", err.Error())
		default:
			auth.WriteJSONError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		}
		return
	}
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{"grant": updated})
}
