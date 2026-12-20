// Package f23bi implements R28-F23: R37 Embedded Analytics & Executive Dashboards
// (Real RS256 short-lived embed JWT minting & verification, JWKS export,
// persistent report schedules, OWN-15 external BI fallback, <250ms P95 SLA).
// Part of #2 (R28-F23), Refs #18.
package f23bi

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	vcrypto "github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/resilienthttp"
	bolt "go.etcd.io/bbolt"
)

const (
	CanonicalRoute      = "/api/v2/vipro_vpn/r37-embedded-analytics-executive-dashboards"
	AliasRoute          = "/api/v2/vipro_vpn/bi-analytics"
	CloudEventType      = "com.aether.r28.r37_embedded_analytics_executive_dashboards.v1"
	ProviderUnavailable = "OWN15_PROVIDER_UNAVAILABLE"
	MaxEmbedTTLSeconds  = 900
	bucketSchedules     = "f23_report_schedules"
	bucketOutbox        = "f23_bi_outbox"
)

var (
	ErrNotFound        = errors.New("f23bi: schedule not found")
	ErrVersionConflict = errors.New("f23bi: optimistic lock version conflict")
	ErrDeletedRecord   = errors.New("f23bi: deleted schedule cannot be resurrected")
	ErrValidation      = errors.New("f23bi: validation error")
	ErrInvalidJWT      = errors.New("f23bi: invalid or expired RS256 embed JWT")
)

// ReportSchedule represents a recurring tenant-scoped executive report schedule.
type ReportSchedule struct {
	ScheduleID       string    `json:"schedule_id"`
	TenantID         string    `json:"tenant_id"`
	DashboardID      string    `json:"dashboard_id"`
	Name             string    `json:"name"`
	CronExpr         string    `json:"cron_expr"`
	RecipientChannel string    `json:"recipient_channel"`
	ProviderStatus   string    `json:"provider_status"`
	Version          int64     `json:"version"`
	DeletedAt        *string   `json:"deleted_at,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// UpsertScheduleRequest creates or updates an executive report schedule.
type UpsertScheduleRequest struct {
	ScheduleID       string `json:"schedule_id"`
	DashboardID      string `json:"dashboard_id"`
	Name             string `json:"name"`
	CronExpr         string `json:"cron_expr"`
	RecipientChannel string `json:"recipient_channel"`
	ExpectedVersion  int64  `json:"expected_version,omitempty"`
}

// MintEmbedJWTRequest requests a short-lived RS256 embed token for a dashboard.
type MintEmbedJWTRequest struct {
	DashboardID string `json:"dashboard_id"`
	TTLSeconds  int    `json:"ttl_seconds,omitempty"`
	UpstreamURL string `json:"upstream_url,omitempty"`
}

// EmbedJWTClaims defines the signed RS256 JWT payload.
type EmbedJWTClaims struct {
	Issuer      string `json:"iss"`
	Subject     string `json:"sub"`
	TenantID    string `json:"tid"`
	DashboardID string `json:"did"`
	IssuedAt    int64  `json:"iat"`
	ExpiresAt   int64  `json:"exp"`
}

// CloudEventRecord stores signed CloudEvents in the durable bbolt outbox.
type CloudEventRecord struct {
	ID            string    `json:"id"`
	Type          string    `json:"type"`
	TenantID      string    `json:"tenant_id"`
	Subject       string    `json:"subject"`
	PayloadSHA256 string    `json:"payload_sha256"`
	HMACSignature string    `json:"hmac_signature"`
	CreatedAt     time.Time `json:"created_at"`
}

// RS256Signer mints and verifies real RSA-2048 SHA-256 JWTs and exports JWKS.
type RS256Signer struct {
	kid  string
	priv *rsa.PrivateKey
}

// NewRS256Signer generates a fresh 2048-bit RSA keypair for RS256 signing.
func NewRS256Signer() (*RS256Signer, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	kid := "vipro-bi-" + vcrypto.SHA256Hex(priv.N.Bytes())[:12]
	return &RS256Signer{kid: kid, priv: priv}, nil
}

// Mint signs an RS256 JWT with bounded short-lived TTL (<= 900s).
func (s *RS256Signer) Mint(tenantID, actorID, dashboardID string, ttlSec int) (string, EmbedJWTClaims, error) {
	if strings.TrimSpace(dashboardID) == "" {
		return "", EmbedJWTClaims{}, fmt.Errorf("%w: dashboard_id is required", ErrValidation)
	}
	if ttlSec <= 0 || ttlSec > MaxEmbedTTLSeconds {
		ttlSec = 300
	}
	now := time.Now().UTC()
	claims := EmbedJWTClaims{
		Issuer:      "vipro-vpn-controlplane",
		Subject:     actorID,
		TenantID:    tenantID,
		DashboardID: dashboardID,
		IssuedAt:    now.Unix(),
		ExpiresAt:   now.Add(time.Duration(ttlSec) * time.Second).Unix(),
	}
	hdrJSON, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": s.kid})
	payJSON, _ := json.Marshal(claims)
	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(payJSON)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.priv, crypto.SHA256, digest[:])
	if err != nil {
		return "", EmbedJWTClaims{}, err
	}
	token := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	return token, claims, nil
}

// Verify checks RS256 signature and expiration and returns the verified claims.
func (s *RS256Signer) Verify(token string) (EmbedJWTClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return EmbedJWTClaims{}, ErrInvalidJWT
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return EmbedJWTClaims{}, ErrInvalidJWT
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&s.priv.PublicKey, crypto.SHA256, digest[:], sig); err != nil {
		return EmbedJWTClaims{}, ErrInvalidJWT
	}
	payBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return EmbedJWTClaims{}, ErrInvalidJWT
	}
	var claims EmbedJWTClaims
	if err := json.Unmarshal(payBytes, &claims); err != nil {
		return EmbedJWTClaims{}, ErrInvalidJWT
	}
	if time.Now().UTC().Unix() >= claims.ExpiresAt {
		return EmbedJWTClaims{}, ErrInvalidJWT
	}
	return claims, nil
}

// JWKS returns the public RSA key in RFC 7517 JWK Set format.
func (s *RS256Signer) JWKS() map[string]any {
	eBytes := big.NewInt(int64(s.priv.PublicKey.E)).Bytes()
	return map[string]any{
		"keys": []map[string]any{
			{
				"kty": "RSA",
				"alg": "RS256",
				"use": "sig",
				"kid": s.kid,
				"n":   base64.RawURLEncoding.EncodeToString(s.priv.PublicKey.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(eBytes),
			},
		},
	}
}

// Repository manages ACID bbolt storage for R28-F23.
type Repository struct {
	db        *bolt.DB
	outboxKey []byte
}

// NewRepository initializes buckets and derives the CloudEvents outbox HMAC key.
func NewRepository(db *bolt.DB, masterSecret []byte) (*Repository, error) {
	if db == nil {
		return nil, errors.New("f23bi: nil bbolt db")
	}
	key, err := vcrypto.DerivePurposeKey(masterSecret, "vipro-vpn:f23:cloudevents-outbox")
	if err != nil {
		return nil, err
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range []string{bucketSchedules, bucketOutbox} {
			if _, e := tx.CreateBucketIfNotExists([]byte(b)); e != nil {
				return e
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &Repository{db: db, outboxKey: key}, nil
}

func schedKey(tenantID, id string) []byte { return []byte(tenantID + "::" + id) }

func (r *Repository) appendOutboxTx(tx *bolt.Tx, tenantID, subject string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	hash := vcrypto.SHA256Hex(raw)
	sig, err := vcrypto.SignHMACSHA256(r.outboxKey, raw)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	rec := CloudEventRecord{
		ID:            fmt.Sprintf("ce-f23-%d-%s", now.UnixNano(), hash[:12]),
		Type:          CloudEventType,
		TenantID:      tenantID,
		Subject:       subject,
		PayloadSHA256: hash,
		HMACSignature: sig,
		CreatedAt:     now,
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return tx.Bucket([]byte(bucketOutbox)).Put([]byte(tenantID+"::"+rec.ID), b)
}

// UpsertSchedule persists or updates a report schedule with optimistic locking and non-resurrection.
func (r *Repository) UpsertSchedule(tenantID string, req UpsertScheduleRequest) (ReportSchedule, error) {
	if strings.TrimSpace(req.ScheduleID) == "" || strings.TrimSpace(req.DashboardID) == "" || strings.TrimSpace(req.CronExpr) == "" {
		return ReportSchedule{}, fmt.Errorf("%w: schedule_id, dashboard_id, and cron_expr are required", ErrValidation)
	}
	now := time.Now().UTC()
	var result ReportSchedule
	err := r.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketSchedules))
		k := schedKey(tenantID, req.ScheduleID)
		if existing := b.Get(k); existing != nil {
			var cur ReportSchedule
			if err := json.Unmarshal(existing, &cur); err != nil {
				return err
			}
			if cur.DeletedAt != nil {
				return ErrDeletedRecord
			}
			if req.ExpectedVersion > 0 && cur.Version != req.ExpectedVersion {
				return ErrVersionConflict
			}
			cur.DashboardID = req.DashboardID
			cur.Name = req.Name
			cur.CronExpr = req.CronExpr
			cur.RecipientChannel = req.RecipientChannel
			cur.Version++
			cur.UpdatedAt = now
			result = cur
		} else {
			if req.ExpectedVersion > 0 {
				return ErrVersionConflict
			}
			result = ReportSchedule{
				ScheduleID:       req.ScheduleID,
				TenantID:         tenantID,
				DashboardID:      req.DashboardID,
				Name:             req.Name,
				CronExpr:         req.CronExpr,
				RecipientChannel: req.RecipientChannel,
				ProviderStatus:   "HEALTHY",
				Version:          1,
				CreatedAt:        now,
				UpdatedAt:        now,
			}
		}
		raw, err := json.Marshal(result)
		if err != nil {
			return err
		}
		if err := b.Put(k, raw); err != nil {
			return err
		}
		return r.appendOutboxTx(tx, tenantID, "schedule:"+result.ScheduleID, result)
	})
	return result, err
}

// SoftDeleteSchedule tombstones a schedule so it cannot be resurrected.
func (r *Repository) SoftDeleteSchedule(tenantID, scheduleID string) error {
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	return r.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketSchedules))
		k := schedKey(tenantID, scheduleID)
		raw := b.Get(k)
		if raw == nil {
			return ErrNotFound
		}
		var cur ReportSchedule
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return ErrNotFound
		}
		cur.DeletedAt = &nowStr
		cur.Version++
		cur.UpdatedAt = time.Now().UTC()
		out, err := json.Marshal(cur)
		if err != nil {
			return err
		}
		return b.Put(k, out)
	})
}

// ListSchedules returns active report schedules for a tenant.
func (r *Repository) ListSchedules(tenantID string) ([]ReportSchedule, error) {
	prefix := []byte(tenantID + "::")
	var out []ReportSchedule
	err := r.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket([]byte(bucketSchedules)).Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var s ReportSchedule
			if err := json.Unmarshal(v, &s); err != nil {
				return err
			}
			if s.DeletedAt == nil {
				out = append(out, s)
			}
		}
		return nil
	})
	return out, err
}

// Service coordinates RS256 embed JWT minting and OWN-15 external BI fallback.
type Service struct {
	repo       *Repository
	signer     *RS256Signer
	httpClient *resilienthttp.Client
}

// NewService constructs a Service with RS256 signer and resilient OWN-15 client.
func NewService(repo *Repository, signer *RS256Signer, httpClient *resilienthttp.Client) *Service {
	if httpClient == nil {
		httpClient = resilienthttp.NewClient(resilienthttp.Config{
			ProviderCode:   ProviderUnavailable,
			ConnectTimeout: 2 * time.Second,
			RequestTimeout: 5 * time.Second,
			MaxRetries:     2,
			FailureLimit:   3,
			Window:         30 * time.Second,
			BaseBackoff:    50 * time.Millisecond,
		})
	}
	return &Service{repo: repo, signer: signer, httpClient: httpClient}
}

// MintEmbedToken mints a short-lived RS256 JWT and checks OWN-15 upstream health if configured.
func (s *Service) MintEmbedToken(ctx context.Context, tenantID, actorID string, req MintEmbedJWTRequest) (string, EmbedJWTClaims, bool, error) {
	tok, claims, err := s.signer.Mint(tenantID, actorID, req.DashboardID, req.TTLSeconds)
	if err != nil {
		return "", EmbedJWTClaims{}, false, err
	}
	degraded := false
	if strings.TrimSpace(req.UpstreamURL) != "" {
		body, _ := json.Marshal(map[string]any{"dashboard_id": req.DashboardID, "tenant_id": tenantID})
		httpReq, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, req.UpstreamURL, bytes.NewReader(body))
		if reqErr != nil {
			return "", EmbedJWTClaims{}, false, fmt.Errorf("%w: invalid upstream_url", ErrValidation)
		}
		httpReq.Header.Set("Content-Type", "application/json")
		resp, callErr := s.httpClient.Do(ctx, tenantID, httpReq)
		if callErr != nil || (resp != nil && resp.StatusCode >= 500) {
			degraded = true
		}
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
	}
	return tok, claims, degraded, nil
}

// Handler wires HTTP endpoints with fail-closed auth, rate limiting, and DB-backed idempotency.
type Handler struct {
	svc     *Service
	guard   *auth.Guard
	idem    *idempotency.Store
	limiter *ratelimit.Limiter
}

// NewHandler creates the HTTP handler for R28-F23.
func NewHandler(svc *Service, guard *auth.Guard, idem *idempotency.Store, limiter *ratelimit.Limiter) *Handler {
	return &Handler{svc: svc, guard: guard, idem: idem, limiter: limiter}
}

// RegisterRoutes mounts canonical and alias endpoints on mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	for _, base := range []string{CanonicalRoute, AliasRoute} {
		mux.Handle(base+"/schedules", h.guard.Middleware([]string{"viewer", "operator", "admin"}, http.HandlerFunc(h.handleSchedules)))
		mux.Handle(base+"/schedules/", h.guard.Middleware([]string{"operator", "admin"}, http.HandlerFunc(h.handleScheduleByID)))
		mux.Handle(base+"/embed-token", h.guard.Middleware([]string{"viewer", "operator", "admin"}, http.HandlerFunc(h.handleEmbedToken)))
		mux.Handle(base+"/jwks", h.guard.Middleware([]string{"viewer", "operator", "admin"}, http.HandlerFunc(h.handleJWKS)))
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) []byte {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	raw, _ := json.Marshal(payload)
	_, _ = w.Write(raw)
	return raw
}

func (h *Handler) checkRateLimit(w http.ResponseWriter, tenantID string) bool {
	if h.limiter == nil {
		return true
	}
	ok, retryAfter := h.limiter.Allow(tenantID)
	if !ok {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", int(math.Ceil(retryAfter.Seconds()))))
		auth.WriteJSONError(w, http.StatusTooManyRequests, "RATE_LIMITED", "tenant rate limit exceeded")
		return false
	}
	return true
}

func (h *Handler) handleSchedules(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}
	if !h.checkRateLimit(w, p.TenantID) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		list, err := h.svc.repo.ListSchedules(p.TenantID)
		if err != nil {
			auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to list schedules")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"schedules": list, "count": len(list)})
	case http.MethodPost:
		if !p.HasRole("operator", "admin") {
			auth.WriteJSONError(w, http.StatusForbidden, "FORBIDDEN", "operator or admin role required")
			return
		}
		var raw bytes.Buffer
		if _, err := raw.ReadFrom(http.MaxBytesReader(w, r.Body, 1<<20)); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", "request body unreadable")
			return
		}
		idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
		if idemKey != "" && h.idem != nil {
			rec, found, err := h.idem.Lookup(p.TenantID, "f23:schedules", idemKey, raw.Bytes())
			if errors.Is(err, idempotency.ErrConflict) {
				auth.WriteJSONError(w, http.StatusConflict, "IDEMPOTENCY_CONFLICT", "idempotency key reused with different payload")
				return
			}
			if found {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("X-Idempotency-Replayed", "true")
				w.WriteHeader(rec.StatusCode)
				_, _ = w.Write(rec.ResponseBody)
				return
			}
		}
		var req UpsertScheduleRequest
		if err := json.Unmarshal(raw.Bytes(), &req); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
			return
		}
		sched, err := h.svc.repo.UpsertSchedule(p.TenantID, req)
		if err != nil {
			switch {
			case errors.Is(err, ErrValidation):
				auth.WriteJSONError(w, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
			case errors.Is(err, ErrVersionConflict), errors.Is(err, ErrDeletedRecord):
				auth.WriteJSONError(w, http.StatusConflict, "STATE_CONFLICT", err.Error())
			default:
				auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to save schedule")
			}
			return
		}
		respBytes := writeJSON(w, http.StatusCreated, sched)
		if idemKey != "" && h.idem != nil {
			_ = h.idem.Save(p.TenantID, "f23:schedules", idemKey, raw.Bytes(), http.StatusCreated, respBytes, idempotency.DefaultTTL)
		}
	default:
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
	}
}

func (h *Handler) handleScheduleByID(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}
	if !h.checkRateLimit(w, p.TenantID) {
		return
	}
	if r.Method != http.MethodDelete {
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		return
	}
	parts := strings.Split(strings.TrimSuffix(r.URL.Path, "/"), "/")
	id := parts[len(parts)-1]
	if err := h.svc.repo.SoftDeleteSchedule(p.TenantID, id); err != nil {
		if errors.Is(err, ErrNotFound) {
			auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "schedule not found")
			return
		}
		auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to delete schedule")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "schedule_id": id})
}

func (h *Handler) handleEmbedToken(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}
	if !h.checkRateLimit(w, p.TenantID) {
		return
	}
	if r.Method != http.MethodPost {
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		return
	}
	var req MintEmbedJWTRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed embed request")
		return
	}
	tok, claims, degraded, err := h.svc.MintEmbedToken(r.Context(), p.TenantID, p.ActorID, req)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
		return
	}
	status := http.StatusOK
	providerCode := "HEALTHY"
	if degraded {
		status = http.StatusAccepted
		providerCode = ProviderUnavailable
	}
	writeJSON(w, status, map[string]any{
		"embed_jwt":     tok,
		"claims":        claims,
		"degraded":      degraded,
		"provider_code": providerCode,
	})
}

func (h *Handler) handleJWKS(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}
	if !h.checkRateLimit(w, p.TenantID) {
		return
	}
	if r.Method != http.MethodGet {
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, h.svc.signer.JWKS())
}
