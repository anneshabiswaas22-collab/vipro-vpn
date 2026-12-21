// Package auth implements centralized fail-closed server-side authentication,
// tenant isolation, and RBAC enforcement for all vipro-vpn control-plane routes.
package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	vcrypto "github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	bolt "go.etcd.io/bbolt"
)

const (
	EnvSigningSecret = "VIPRO_AUTH_SIGNING_SECRET"
	apiKeysBucket    = "vipro_api_keys"
)

var (
	ErrUnauthenticated = errors.New("UNAUTHENTICATED")
	ErrTenantMismatch  = errors.New("TENANT_MISMATCH")
	ErrForbiddenRole   = errors.New("FORBIDDEN_ROLE")
	ErrMissingSecret   = errors.New("auth: VIPRO_AUTH_SIGNING_SECRET must be at least 32 bytes")
)

var spoofableHeaders = []string{
	"X-Tenant-Id",
	"X-Actor-Id",
	"X-Actor-Roles",
	"X-Actor-Permissions",
}

// Principal represents a verified authenticated identity resolved strictly
// from cryptographic session tokens or persistent DB API key records.
type Principal struct {
	TenantID    string   `json:"tenant_id"`
	ActorID     string   `json:"actor_id"`
	Roles       []string `json:"roles"`
	Permissions []string `json:"permissions"`
	AuthMethod  string   `json:"auth_method"`
	ExpiresAt   int64    `json:"exp"`
}

// HasRole checks whether the principal holds at least one of the required roles.
func (p Principal) HasRole(required ...string) bool {
	if len(required) == 0 {
		return true
	}
	for _, r := range p.Roles {
		for _, want := range required {
			if r == want {
				return true
			}
		}
	}
	return false
}

// APIKeyRecord is stored persistently in bbolt keyed by SHA-256 lookup_hash.
type APIKeyRecord struct {
	KeyID       string    `json:"key_id"`
	TenantID    string    `json:"tenant_id"`
	ActorID     string    `json:"actor_id"`
	LookupHash  string    `json:"lookup_hash"`
	Roles       []string  `json:"roles"`
	Permissions []string  `json:"permissions"`
	Revoked     bool      `json:"revoked"`
	ExpiresAt   time.Time `json:"expires_at"`
	CreatedAt   time.Time `json:"created_at"`
}

type principalCtxKey struct{}

// PrincipalFromContext extracts the verified Principal from context.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalCtxKey{}).(Principal)
	return p, ok
}

// Guard enforces fail-closed authentication, tenant isolation, and RBAC.
type Guard struct {
	db            *bolt.DB
	signingSecret []byte
	now           func() time.Time
}

// NewGuard constructs a Guard with a validated signing secret (>= 32 bytes) and bbolt DB.
func NewGuard(db *bolt.DB, signingSecret []byte) (*Guard, error) {
	if db == nil {
		return nil, errors.New("auth: bbolt db is required")
	}
	if len(signingSecret) < vcrypto.MinMasterSecretBytes {
		return nil, ErrMissingSecret
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists([]byte(apiKeysBucket))
		return err
	}); err != nil {
		return nil, err
	}
	secretCopy := append([]byte(nil), signingSecret...)
	return &Guard{
		db:            db,
		signingSecret: secretCopy,
		now:           time.Now,
	}, nil
}

// NewGuardFromEnv reads VIPRO_AUTH_SIGNING_SECRET from environment and fails closed if missing/short.
func NewGuardFromEnv(db *bolt.DB) (*Guard, error) {
	return NewGuard(db, []byte(os.Getenv(EnvSigningSecret)))
}

// RegisterAPIKey persists a SHA-256 hashed API key record in bbolt (never stores plaintext).
func (g *Guard) RegisterAPIKey(rawKey string, rec APIKeyRecord) error {
	if len(rawKey) < 16 {
		return errors.New("auth: raw API key must be at least 16 chars")
	}
	if rec.TenantID == "" || rec.ActorID == "" || rec.KeyID == "" {
		return errors.New("auth: key_id, tenant_id, and actor_id are required")
	}
	rec.LookupHash = vcrypto.SHA256Hex([]byte(rawKey))
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = g.now().UTC()
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return g.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(apiKeysBucket)).Put([]byte(rec.LookupHash), data)
	})
}

// RevokeAPIKey marks an API key revoked in persistent storage.
func (g *Guard) RevokeAPIKey(rawKey string) error {
	hash := vcrypto.SHA256Hex([]byte(rawKey))
	return g.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(apiKeysBucket))
		raw := b.Get([]byte(hash))
		if raw == nil {
			return errors.New("auth: api key not found")
		}
		var rec APIKeyRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return err
		}
		rec.Revoked = true
		updated, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		return b.Put([]byte(hash), updated)
	})
}

// IssueSessionToken mints an HMAC-SHA256 signed session token (base64url(payload).hexsig).
func (g *Guard) IssueSessionToken(p Principal, ttl time.Duration) (string, error) {
	if p.TenantID == "" || p.ActorID == "" {
		return "", errors.New("auth: tenant_id and actor_id are required")
	}
	p.AuthMethod = "session_hmac"
	p.ExpiresAt = g.now().UTC().Add(ttl).Unix()
	payload, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	sig, err := vcrypto.SignHMACSHA256(g.signingSecret, []byte(encoded))
	if err != nil {
		return "", err
	}
	return encoded + "." + sig, nil
}

// AuthenticateRequest verifies credentials and rejects spoofed identity headers.
func (g *Guard) AuthenticateRequest(r *http.Request) (Principal, error) {
	// Never trust or allow spoofed identity/role headers.
	for _, h := range spoofableHeaders {
		if strings.TrimSpace(r.Header.Get(h)) != "" {
			return Principal{}, ErrUnauthenticated
		}
	}

	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(authz, "Bearer ") {
		token := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
		if token == "" {
			return Principal{}, ErrUnauthenticated
		}
		if strings.Contains(token, ".") {
			return g.verifySessionToken(token)
		}
		return g.verifyAPIKey(token)
	}

	if apiKey := strings.TrimSpace(r.Header.Get("X-API-Key")); apiKey != "" {
		return g.verifyAPIKey(apiKey)
	}

	return Principal{}, ErrUnauthenticated
}

func (g *Guard) verifySessionToken(token string) (Principal, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return Principal{}, ErrUnauthenticated
	}
	if !vcrypto.VerifyHMACSHA256(g.signingSecret, []byte(parts[0]), parts[1]) {
		return Principal{}, ErrUnauthenticated
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Principal{}, ErrUnauthenticated
	}
	var p Principal
	if err := json.Unmarshal(raw, &p); err != nil {
		return Principal{}, ErrUnauthenticated
	}
	if p.TenantID == "" || p.ActorID == "" || p.ExpiresAt <= g.now().UTC().Unix() {
		return Principal{}, ErrUnauthenticated
	}
	p.AuthMethod = "session_hmac"
	return p, nil
}

func (g *Guard) verifyAPIKey(rawKey string) (Principal, error) {
	hash := vcrypto.SHA256Hex([]byte(rawKey))
	var rec APIKeyRecord
	found := false
	err := g.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket([]byte(apiKeysBucket)).Get([]byte(hash))
		if raw == nil {
			return nil
		}
		found = true
		return json.Unmarshal(raw, &rec)
	})
	if err != nil || !found {
		return Principal{}, ErrUnauthenticated
	}
	if rec.Revoked || (!rec.ExpiresAt.IsZero() && g.now().UTC().After(rec.ExpiresAt)) {
		return Principal{}, ErrUnauthenticated
	}
	return Principal{
		TenantID:    rec.TenantID,
		ActorID:     rec.ActorID,
		Roles:       rec.Roles,
		Permissions: rec.Permissions,
		AuthMethod:  "api_key_db",
		ExpiresAt:   rec.ExpiresAt.Unix(),
	}, nil
}

// EnforceTenant checks that requestedTenant matches the authenticated principal's tenant.
func EnforceTenant(p Principal, requestedTenant string) error {
	if requestedTenant == "" {
		return nil
	}
	if !vcrypto.ConstantTimeEqual([]byte(p.TenantID), []byte(requestedTenant)) {
		return ErrTenantMismatch
	}
	return nil
}

// Middleware wraps an http.Handler with fail-closed auth, role checks, and Cache-Control: no-store.
func (g *Guard) Middleware(requiredRoles []string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		p, err := g.AuthenticateRequest(r)
		if err != nil {
			WriteJSONError(w, http.StatusUnauthorized, "UNAUTHENTICATED", "valid server-side credentials are required")
			return
		}
		if len(requiredRoles) > 0 && !p.HasRole(requiredRoles...) {
			WriteJSONError(w, http.StatusForbidden, "FORBIDDEN_ROLE", "actor lacks required role")
			return
		}
		ctx := context.WithValue(r.Context(), principalCtxKey{}, p)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// WriteJSONError writes a standardized JSON error response with Cache-Control: no-store.
func WriteJSONError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]string{
			"code":    code,
			"message": message,
		},
	})
}
