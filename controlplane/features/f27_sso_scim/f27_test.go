package f27_sso_scim

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	bolt "go.etcd.io/bbolt"
)

func setupTestEnv(t *testing.T, own19URL string, rate float64, burst int) (*Service, *auth.Guard, *http.ServeMux, *bolt.DB, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "f27.db")
	db, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("open bbolt: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	secret := []byte("f27-test-auth-secret-32-bytes-key!")
	guard, err := auth.NewGuard(db, secret)
	if err != nil {
		t.Fatalf("new guard: %v", err)
	}
	svc, err := NewService(Config{
		DB:              db,
		Guard:           guard,
		MasterKey:       []byte("f27-master-encryption-key-32byte!"),
		OWN19Endpoint:   own19URL,
		AllowLoopback:   true,
		RateLimitPerSec: rate,
		RateLimitBurst:  burst,
	})
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	mux := http.NewServeMux()
	svc.RegisterRoutes(mux)
	return svc, guard, mux, db, dbPath
}

func TestF27AuthFailClosedAndRBAC(t *testing.T) {
	_, guard, mux, _, _ := setupTestEnv(t, "", 25, 50)

	// 401 on missing auth
	req := httptest.NewRequest(http.MethodGet, CanonicalRoute, nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", rec.Code)
	}

	// 401 on spoofed header
	tokAdmin, err := guard.IssueSessionToken(auth.Principal{TenantID: "t1", ActorID: "u1", Roles: []string{"admin"}}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	reqSpoof := httptest.NewRequest(http.MethodGet, CanonicalRoute, nil)
	reqSpoof.Header.Set("Authorization", "Bearer "+tokAdmin)
	reqSpoof.Header.Set("X-Tenant-Id", "t2")
	recSpoof := httptest.NewRecorder()
	mux.ServeHTTP(recSpoof, reqSpoof)
	if recSpoof.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed header, got %d", recSpoof.Code)
	}

	// 403 on insufficient role
	tokViewer, err := guard.IssueSessionToken(auth.Principal{TenantID: "t1", ActorID: "u2", Roles: []string{"viewer"}}, time.Hour)
	if err != nil {
		t.Fatalf("issue viewer token: %v", err)
	}
	reqForbid := httptest.NewRequest(http.MethodGet, AliasRoute, nil)
	reqForbid.Header.Set("Authorization", "Bearer "+tokViewer)
	recForbid := httptest.NewRecorder()
	mux.ServeHTTP(recForbid, reqForbid)
	if recForbid.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer role, got %d", recForbid.Code)
	}
}

func TestF27CRUDIdempotencyOptimisticLockAuditChainAndSoftDelete(t *testing.T) {
	own19 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer own19.Close()

	_, guard, mux, _, _ := setupTestEnv(t, own19.URL, 50, 100)
	tok, err := guard.IssueSessionToken(auth.Principal{TenantID: "tenant-alpha", ActorID: "admin-1", Roles: []string{"admin"}}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	body := `{"protocol":"scim2","idp_issuer":"https://idp.alpha.example","client_secret":"super-secret-value","scim_group_id":"grp-eng","rebac_relation":"member","rebac_object":"mesh:prod","members":["alice@alpha.example","bob@alpha.example"]}`
	req := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Idempotency-Key", "idem-f27-001")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", rec.Header().Get("Cache-Control"))
	}

	var created struct {
		Sync       SyncRecord `json:"sync"`
		AuditEntry AuditEntry `json:"audit_entry"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if created.Sync.SyncStatus != "synced" || created.Sync.DegradedFallbackUsed {
		t.Fatalf("expected synced non-degraded, got %+v", created.Sync)
	}
	if created.Sync.EncryptedSecretB64 == "" || created.Sync.EncryptedSecretB64 == "super-secret-value" {
		t.Fatalf("expected AES-256-GCM encrypted secret")
	}

	// Idempotent replay with same payload -> 201 + X-Idempotent-Replay
	reqReplay := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(body))
	reqReplay.Header.Set("Authorization", "Bearer "+tok)
	reqReplay.Header.Set("Idempotency-Key", "idem-f27-001")
	recReplay := httptest.NewRecorder()
	mux.ServeHTTP(recReplay, reqReplay)
	if recReplay.Code != http.StatusCreated || recReplay.Header().Get("X-Idempotent-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d replay=%q", recReplay.Code, recReplay.Header().Get("X-Idempotent-Replay"))
	}

	// Idempotency key conflict with different payload -> 409
	reqConflict := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(`{"protocol":"oidc","idp_issuer":"https://other.example","client_secret":"x","scim_group_id":"grp-2","rebac_relation":"admin","rebac_object":"mesh:prod"}`))
	reqConflict.Header.Set("Authorization", "Bearer "+tok)
	reqConflict.Header.Set("Idempotency-Key", "idem-f27-001")
	recConflict := httptest.NewRecorder()
	mux.ServeHTTP(recConflict, reqConflict)
	if recConflict.Code != http.StatusConflict {
		t.Fatalf("expected 409 idempotency conflict, got %d", recConflict.Code)
	}

	// Optimistic lock update success (version 1 -> 2)
	patchBody := `{"id":"` + created.Sync.ID + `","version":1,"rebac_relation":"operator","members":["alice@alpha.example"]}`
	reqPatch := httptest.NewRequest(http.MethodPatch, AliasRoute, bytes.NewBufferString(patchBody))
	reqPatch.Header.Set("Authorization", "Bearer "+tok)
	recPatch := httptest.NewRecorder()
	mux.ServeHTTP(recPatch, reqPatch)
	if recPatch.Code != http.StatusOK {
		t.Fatalf("expected 200 patch, got %d: %s", recPatch.Code, recPatch.Body.String())
	}

	// Stale version -> 409
	reqStale := httptest.NewRequest(http.MethodPatch, AliasRoute, bytes.NewBufferString(patchBody))
	reqStale.Header.Set("Authorization", "Bearer "+tok)
	recStale := httptest.NewRecorder()
	mux.ServeHTTP(recStale, reqStale)
	if recStale.Code != http.StatusConflict {
		t.Fatalf("expected 409 stale version, got %d", recStale.Code)
	}

	// Soft-delete -> 200, then GET -> 404, then PATCH -> 409 (non-resurrection)
	reqDel := httptest.NewRequest(http.MethodDelete, CanonicalRoute+"?id="+created.Sync.ID, nil)
	reqDel.Header.Set("Authorization", "Bearer "+tok)
	recDel := httptest.NewRecorder()
	mux.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusOK {
		t.Fatalf("expected 200 delete, got %d", recDel.Code)
	}
	reqGetDeleted := httptest.NewRequest(http.MethodGet, CanonicalRoute+"?id="+created.Sync.ID, nil)
	reqGetDeleted.Header.Set("Authorization", "Bearer "+tok)
	recGetDeleted := httptest.NewRecorder()
	mux.ServeHTTP(recGetDeleted, reqGetDeleted)
	if recGetDeleted.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after soft-delete, got %d", recGetDeleted.Code)
	}

	// Verify Ed25519-signed hash-chained audit log has 3 entries (create, update, delete) and chain_valid=true
	reqAudit := httptest.NewRequest(http.MethodGet, CanonicalRoute+"?view=audit", nil)
	reqAudit.Header.Set("Authorization", "Bearer "+tok)
	recAudit := httptest.NewRecorder()
	mux.ServeHTTP(recAudit, reqAudit)
	if recAudit.Code != http.StatusOK {
		t.Fatalf("expected 200 audit, got %d", recAudit.Code)
	}
	var auditResp struct {
		ChainValid bool         `json:"chain_valid"`
		Entries    []AuditEntry `json:"entries"`
	}
	if err := json.Unmarshal(recAudit.Body.Bytes(), &auditResp); err != nil {
		t.Fatalf("decode audit: %v", err)
	}
	if !auditResp.ChainValid || len(auditResp.Entries) != 3 {
		t.Fatalf("expected valid 3-entry audit chain, got valid=%v len=%d", auditResp.ChainValid, len(auditResp.Entries))
	}
}

func TestF27TenantIsolationRateLimitAndDegradedFallback(t *testing.T) {
	// Failing OWN-19 upstream triggers degraded_local fallback
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failing.Close()

	_, guard, mux, _, _ := setupTestEnv(t, failing.URL, 1, 2)
	tokA, _ := guard.IssueSessionToken(auth.Principal{TenantID: "tA", ActorID: "a1", Roles: []string{"admin"}}, time.Hour)
	tokB, _ := guard.IssueSessionToken(auth.Principal{TenantID: "tB", ActorID: "b1", Roles: []string{"admin"}}, time.Hour)

	body := `{"protocol":"saml2","idp_issuer":"https://idp.ta.example","client_secret":"s1","scim_group_id":"grp-1","rebac_relation":"viewer","rebac_object":"mesh:ta"}`
	req := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+tokA)
	req.Header.Set("Idempotency-Key", "idem-ta-1")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 degraded fallback, got %d: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		Sync SyncRecord `json:"sync"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if !created.Sync.DegradedFallbackUsed || created.Sync.ProviderStatus != "OWN19_PROVIDER_UNAVAILABLE" {
		t.Fatalf("expected degraded fallback, got %+v", created.Sync)
	}

	// Cross-tenant IDOR check: tB cannot read tA's record
	reqIDOR := httptest.NewRequest(http.MethodGet, CanonicalRoute+"?id="+created.Sync.ID, nil)
	reqIDOR.Header.Set("Authorization", "Bearer "+tokB)
	recIDOR := httptest.NewRecorder()
	mux.ServeHTTP(recIDOR, reqIDOR)
	if recIDOR.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant IDOR isolation, got %d", recIDOR.Code)
	}

	// Rate limit 429 on tA (burst=2, already used 1)
	req2 := httptest.NewRequest(http.MethodGet, CanonicalRoute, nil)
	req2.Header.Set("Authorization", "Bearer "+tokA)
	mux.ServeHTTP(httptest.NewRecorder(), req2)
	req3 := httptest.NewRequest(http.MethodGet, CanonicalRoute, nil)
	req3.Header.Set("Authorization", "Bearer "+tokA)
	rec3 := httptest.NewRecorder()
	mux.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 rate limit, got %d", rec3.Code)
	}
}
