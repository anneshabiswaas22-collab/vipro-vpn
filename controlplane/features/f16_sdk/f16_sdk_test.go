package f16sdk

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	bolt "go.etcd.io/bbolt"
)

func setupF16Env(t *testing.T, burst int) (*http.ServeMux, *auth.Guard, *Service, *Repository) {
	t.Helper()
	db, err := bolt.Open(filepath.Join(t.TempDir(), "f16.db"), 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("bolt.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	secret := []byte("0123456789abcdef0123456789abcdef-f16-secret")
	guard, err := auth.NewGuard(db, secret)
	if err != nil {
		t.Fatalf("NewGuard: %v", err)
	}
	idem, err := idempotency.NewStore(db)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	repo, err := NewRepository(db)
	if err != nil {
		t.Fatalf("NewRepository: %v", err)
	}
	svc, err := NewService(repo)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	h := NewHandler(svc, repo, guard, idem, ratelimit.NewLimiter(10, burst))
	mux := http.NewServeMux()
	h.Register(mux)
	return mux, guard, svc, repo
}

func TestF16UnitEd25519ManifestSigningAndScopeValidation(t *testing.T) {
	_, _, svc, _ := setupF16Env(t, 20)
	if _, _, err := svc.CreateGrant("tenant-a", "u1", CreateGrantRequest{Label: "bad", Scopes: []string{"root:all"}}); err == nil {
		t.Fatal("expected ErrInvalidScope for disallowed scope")
	}
	grant, rawKey, err := svc.CreateGrant("tenant-a", "u1", CreateGrantRequest{Label: "ci-sdk", Scopes: []string{"vpn:read", "sdk:download"}})
	if err != nil {
		t.Fatalf("CreateGrant failed: %v", err)
	}
	if !strings.HasPrefix(rawKey, "vipro_sdk_v1_") {
		t.Fatalf("unexpected key prefix: %s", rawKey)
	}
	if !svc.VerifyManifestSignature(grant) {
		t.Fatal("Ed25519 manifest signature verification failed")
	}
	tampered := grant
	tampered.ContractSHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
	if svc.VerifyManifestSignature(tampered) {
		t.Fatal("Ed25519 verification accepted tampered contract digest")
	}
}

func TestF16IntegrationAuthIdempotencyRevokeAndRateLimit(t *testing.T) {
	mux, guard, _, _ := setupF16Env(t, 10)
	adminTok, _ := guard.IssueSessionToken(auth.Principal{TenantID: "tenant-a", ActorID: "admin-a", Roles: []string{"admin"}}, time.Hour)
	otherTok, _ := guard.IssueSessionToken(auth.Principal{TenantID: "tenant-b", ActorID: "admin-b", Roles: []string{"admin"}}, time.Hour)

	// 401 unauthenticated
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, CanonicalRoute, nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rr.Code)
	}

	// 201 create grant with Idempotency-Key
	body := `{"grant_id":"grt-01","label":"edge-agent","scopes":["vpn:read","policy:read"]}`
	req := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+adminTok)
	req.Header.Set("Idempotency-Key", "idem-f16-1")
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201+no-store, got %d: %s", rr.Code, rr.Body.String())
	}

	// Replay with mismatched payload -> 409
	reqConflict := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(`{"grant_id":"grt-02","label":"other","scopes":["vpn:read"]}`))
	reqConflict.Header.Set("Authorization", "Bearer "+adminTok)
	reqConflict.Header.Set("Idempotency-Key", "idem-f16-1")
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, reqConflict)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 idempotency conflict, got %d", rr.Code)
	}

	// Cross-tenant isolation check
	reqOther := httptest.NewRequest(http.MethodGet, AliasRoute, nil)
	reqOther.Header.Set("Authorization", "Bearer "+otherTok)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, reqOther)
	var otherList struct {
		Items []APIKeyGrant `json:"items"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &otherList)
	if len(otherList.Items) != 0 {
		t.Fatalf("tenant-b saw tenant-a grants: %d", len(otherList.Items))
	}

	// Optimistic lock mismatch on revoke -> 409
	reqBadRevoke := httptest.NewRequest(http.MethodDelete, AliasRoute, bytes.NewBufferString(`{"grant_id":"grt-01","version":5}`))
	reqBadRevoke.Header.Set("Authorization", "Bearer "+adminTok)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, reqBadRevoke)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 version conflict, got %d", rr.Code)
	}

	// Valid revoke -> 200 OK
	reqRevoke := httptest.NewRequest(http.MethodDelete, AliasRoute, bytes.NewBufferString(`{"grant_id":"grt-01","version":1}`))
	reqRevoke.Header.Set("Authorization", "Bearer "+adminTok)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, reqRevoke)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 revoke, got %d", rr.Code)
	}

	// Resurrection attempt -> 409 Conflict
	reqResurrect := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(body))
	reqResurrect.Header.Set("Authorization", "Bearer "+adminTok)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, reqResurrect)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 non-resurrection, got %d", rr.Code)
	}
}

func TestF16RateLimitAndUIContract(t *testing.T) {
	mux, guard, _, _ := setupF16Env(t, 1)
	tok, _ := guard.IssueSessionToken(auth.Principal{TenantID: "tenant-rl", ActorID: "v1", Roles: []string{"viewer"}}, time.Hour)

	req1 := httptest.NewRequest(http.MethodGet, CanonicalRoute, nil)
	req1.Header.Set("Authorization", "Bearer "+tok)
	rr1 := httptest.NewRecorder()
	mux.ServeHTTP(rr1, req1)
	if rr1.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr1.Code)
	}
	var payload map[string]any
	_ = json.Unmarshal(rr1.Body.Bytes(), &payload)
	if payload["feature_id"] != "R28-F16" || payload["sdk_version"] != FrozenVersion {
		t.Fatalf("unexpected UI contract: %+v", payload)
	}

	req2 := httptest.NewRequest(http.MethodGet, CanonicalRoute, nil)
	req2.Header.Set("Authorization", "Bearer "+tok)
	rr2 := httptest.NewRecorder()
	mux.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", rr2.Code)
	}
}
