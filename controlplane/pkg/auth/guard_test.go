package auth

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func openTestDB(t *testing.T) *bolt.DB {
	t.Helper()
	db, err := bolt.Open(filepath.Join(t.TempDir(), "auth.db"), 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("bolt.Open failed: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestGuardRejectsWeakSecretAndSpoofedHeaders(t *testing.T) {
	db := openTestDB(t)
	if _, err := NewGuard(db, []byte("too-short")); err != ErrMissingSecret {
		t.Fatalf("expected ErrMissingSecret, got %v", err)
	}

	secret := []byte("0123456789abcdef0123456789abcdef-vipro-auth")
	g, err := NewGuard(db, secret)
	if err != nil {
		t.Fatalf("NewGuard failed: %v", err)
	}

	tok, err := g.IssueSessionToken(Principal{
		TenantID: "tenant-alpha",
		ActorID:  "user-1",
		Roles:    []string{"admin"},
	}, time.Hour)
	if err != nil {
		t.Fatalf("IssueSessionToken failed: %v", err)
	}

	// Spoofed x-tenant-id must be rejected with 401 even if Bearer token is valid.
	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("X-Tenant-Id", "tenant-beta")
	if _, err := g.AuthenticateRequest(req); err != ErrUnauthenticated {
		t.Fatalf("expected ErrUnauthenticated for spoofed header, got %v", err)
	}
}

func TestGuardAPIKeyPersistenceAndRBACMiddleware(t *testing.T) {
	db := openTestDB(t)
	secret := []byte("0123456789abcdef0123456789abcdef-vipro-auth")
	g, err := NewGuard(db, secret)
	if err != nil {
		t.Fatalf("NewGuard failed: %v", err)
	}

	rawKey := "vipro_live_key_0123456789abcdef"
	if err := g.RegisterAPIKey(rawKey, APIKeyRecord{
		KeyID:     "k1",
		TenantID:  "tenant-a",
		ActorID:   "svc-a",
		Roles:     []string{"viewer"},
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatalf("RegisterAPIKey failed: %v", err)
	}

	handler := g.Middleware([]string{"admin"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Viewer requesting admin route -> 403 FORBIDDEN_ROLE + Cache-Control: no-store
	req := httptest.NewRequest(http.MethodGet, "/admin", nil)
	req.Header.Set("X-API-Key", rawKey)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rr.Code)
	}
	if rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", rr.Header().Get("Cache-Control"))
	}

	// Missing credentials -> 401
	req2 := httptest.NewRequest(http.MethodGet, "/admin", nil)
	rr2 := httptest.NewRecorder()
	handler.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rr2.Code)
	}

	// Tenant mismatch check
	p, err := g.AuthenticateRequest(req)
	if err != nil {
		t.Fatalf("AuthenticateRequest failed: %v", err)
	}
	if err := EnforceTenant(p, "tenant-b"); err != ErrTenantMismatch {
		t.Fatalf("expected ErrTenantMismatch, got %v", err)
	}

	// Revocation must fail closed
	if err := g.RevokeAPIKey(rawKey); err != nil {
		t.Fatalf("RevokeAPIKey failed: %v", err)
	}
	if _, err := g.AuthenticateRequest(req); err != ErrUnauthenticated {
		t.Fatalf("expected ErrUnauthenticated after revoke, got %v", err)
	}
}
