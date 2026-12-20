package f18vault

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/resilienthttp"
	bolt "go.etcd.io/bbolt"
)

func newF18TestEnv(t *testing.T, rate float64, burst int) (*bolt.DB, *Repository, *auth.Guard, *http.ServeMux, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "f18.db")
	db, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("open bolt: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	secret := []byte("f18-vault-master-secret-01234567")
	guard, err := auth.NewGuard(db, secret)
	if err != nil {
		t.Fatalf("new guard: %v", err)
	}
	idem, err := idempotency.NewStore(db)
	if err != nil {
		t.Fatalf("new idem: %v", err)
	}
	repo, err := NewRepository(db, secret)
	if err != nil {
		t.Fatalf("new repo: %v", err)
	}
	client := resilienthttp.NewClient(resilienthttp.Config{
		ProviderCode:         ProviderUnavailable,
		ConnectTimeout:       500 * time.Millisecond,
		RequestTimeout:       time.Second,
		MaxRetries:           1,
		FailureLimit:         2,
		Window:               10 * time.Second,
		BaseBackoff:          5 * time.Millisecond,
		AllowLoopbackForTest: true,
	})
	svc := NewService(repo, client)
	h := NewHandler(svc, guard, idem, ratelimit.NewLimiter(rate, burst))
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	return db, repo, guard, mux, dbPath
}

func issueF18Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles []string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func TestUnitTransitiveZanzibarReBACAndAES256GCMZeroPlaintextAtRest(t *testing.T) {
	_, repo, _, _, _ := newF18TestEnv(t, 100, 100)

	item, err := repo.StoreSecret("tenant-a", "alice", StoreSecretRequest{
		VaultID:         "wg-privkey-1",
		Label:           "Frankfurt WireGuard Private Key",
		PlaintextSecret: "SUPER_SECRET_WG_KEY_MATERIAL",
	})
	if err != nil {
		t.Fatalf("store secret: %v", err)
	}
	if item.CiphertextAES256GCM == "SUPER_SECRET_WG_KEY_MATERIAL" {
		t.Fatalf("plaintext must never be stored at rest")
	}

	// Owner can decrypt
	plain, err := repo.DecryptSecret("tenant-a", "alice", "wg-privkey-1")
	if err != nil || plain != "SUPER_SECRET_WG_KEY_MATERIAL" {
		t.Fatalf("owner decrypt failed: plain=%q err=%v", plain, err)
	}

	// Bob denied before ReBAC grant
	if _, err := repo.DecryptSecret("tenant-a", "bob", "wg-privkey-1"); err != ErrReBACDenied {
		t.Fatalf("expected ErrReBACDenied for bob, got %v", err)
	}

	// Grant transitive group membership: vault:wg-privkey-1#reader@group:sre#member + group:sre#member@user:bob
	_, _ = repo.GrantTuple("tenant-a", GrantTupleRequest{
		ObjectRef: "vault:wg-privkey-1", Relation: "reader", SubjectRef: "group:sre#member",
	})
	_, _ = repo.GrantTuple("tenant-a", GrantTupleRequest{
		ObjectRef: "group:sre", Relation: "member", SubjectRef: "user:bob",
	})
	plainBob, err := repo.DecryptSecret("tenant-a", "bob", "wg-privkey-1")
	if err != nil || plainBob != "SUPER_SECRET_WG_KEY_MATERIAL" {
		t.Fatalf("expected transitive ReBAC decrypt for bob, got plain=%q err=%v", plainBob, err)
	}
}

func TestIntegrationPersistenceOptimisticLockNonResurrectionAndAuditChain(t *testing.T) {
	db, repo, _, _, dbPath := newF18TestEnv(t, 100, 100)

	_, err := repo.StoreSecret("tenant-a", "alice", StoreSecretRequest{
		VaultID: "v1", Label: "Key 1", PlaintextSecret: "secret-1",
	})
	if err != nil {
		t.Fatalf("store v1: %v", err)
	}
	// Stale version -> ErrVersionConflict
	_, err = repo.StoreSecret("tenant-a", "alice", StoreSecretRequest{
		VaultID: "v1", Label: "Key 1", PlaintextSecret: "secret-2", ExpectedVersion: 42,
	})
	if err != ErrVersionConflict {
		t.Fatalf("expected ErrVersionConflict, got %v", err)
	}
	// Soft delete + non-resurrection
	if err := repo.SoftDeleteVaultItem("tenant-a", "alice", "v1"); err != nil {
		t.Fatalf("soft delete: %v", err)
	}
	_, err = repo.StoreSecret("tenant-a", "alice", StoreSecretRequest{
		VaultID: "v1", Label: "Resurrect", PlaintextSecret: "nope",
	})
	if err != ErrDeletedRecord {
		t.Fatalf("expected ErrDeletedRecord, got %v", err)
	}

	_, _ = repo.StoreSecret("tenant-a", "alice", StoreSecretRequest{
		VaultID: "v2", Label: "Key 2", PlaintextSecret: "persisted-secret",
	})
	_ = db.Close()

	db2, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer db2.Close()
	repo2, err := NewRepository(db2, []byte("f18-vault-master-secret-01234567"))
	if err != nil {
		t.Fatalf("repo2: %v", err)
	}
	plain, err := repo2.DecryptSecret("tenant-a", "alice", "v2")
	if err != nil || plain != "persisted-secret" {
		t.Fatalf("expected persisted-secret after reopen, got %q err=%v", plain, err)
	}
	entries, err := repo2.ListAuditEntries("tenant-a")
	if err != nil || len(entries) < 3 {
		t.Fatalf("expected >= 3 audit entries after reopen, got %d err=%v", len(entries), err)
	}
}

func TestHTTPContractAuthTenantIsolationDegradedOWN19AndRateLimit(t *testing.T) {
	_, _, guard, mux, _ := newF18TestEnv(t, 100, 100)
	tokAlice := issueF18Token(t, guard, "tenant-a", "alice", []string{"operator"})
	tokOtherTenant := issueF18Token(t, guard, "tenant-b", "alice", []string{"viewer"})

	// 1. Missing auth -> 401
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, CanonicalRoute+"/audit", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}

	// 2. Spoofed x-actor-id -> 401
	rSpoof := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/audit", nil)
	rSpoof.Header.Set("Authorization", "Bearer "+tokAlice)
	rSpoof.Header.Set("x-actor-id", "root")
	wSpoof := httptest.NewRecorder()
	mux.ServeHTTP(wSpoof, rSpoof)
	if wSpoof.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed header, got %d", wSpoof.Code)
	}

	// 3. Store secret with Idempotency-Key -> 201 + no-store
	body := `{"vault_id":"k1","label":"TLS Cert","plaintext_secret":"pem-data-123"}`
	rStore := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/vault", bytes.NewBufferString(body))
	rStore.Header.Set("Authorization", "Bearer "+tokAlice)
	rStore.Header.Set("Idempotency-Key", "idem-f18-1")
	wStore := httptest.NewRecorder()
	mux.ServeHTTP(wStore, rStore)
	if wStore.Code != http.StatusCreated || wStore.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 + no-store, got %d", wStore.Code)
	}

	// 4. Idempotency conflict -> 409
	rConf := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/vault", bytes.NewBufferString(`{"vault_id":"k1","label":"Altered","plaintext_secret":"other"}`))
	rConf.Header.Set("Authorization", "Bearer "+tokAlice)
	rConf.Header.Set("Idempotency-Key", "idem-f18-1")
	wConf := httptest.NewRecorder()
	mux.ServeHTTP(wConf, rConf)
	if wConf.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency conflict, got %d", wConf.Code)
	}

	// 5. Cross-tenant decrypt must be denied (403)
	rOther := httptest.NewRequest(http.MethodGet, AliasRoute+"/vault/k1", nil)
	rOther.Header.Set("Authorization", "Bearer "+tokOtherTenant)
	wOther := httptest.NewRecorder()
	mux.ServeHTTP(wOther, rOther)
	if wOther.Code != http.StatusForbidden {
		t.Fatalf("expected 403 cross-tenant decrypt denial, got %d", wOther.Code)
	}

	// 6. Degraded OWN-19 upstream check returns 202 + OWN19_PROVIDER_UNAVAILABLE while serving local Zanzibar decision
	failingOwn19 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failingOwn19.Close()
	chkBody, _ := json.Marshal(CheckReBACRequest{
		ObjectRef:   "vault:k1",
		Relation:    "reader",
		SubjectRef:  "user:alice",
		UpstreamURL: failingOwn19.URL,
	})
	rChk := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/rebac/check", bytes.NewReader(chkBody))
	rChk.Header.Set("Authorization", "Bearer "+tokAlice)
	wChk := httptest.NewRecorder()
	mux.ServeHTTP(wChk, rChk)
	if wChk.Code != http.StatusAccepted || !bytes.Contains(wChk.Body.Bytes(), []byte(ProviderUnavailable)) {
		t.Fatalf("expected 202 + %s, got %d %s", ProviderUnavailable, wChk.Code, wChk.Body.String())
	}

	// 7. Rate limit -> 429
	_, _, guardRL, muxRL, _ := newF18TestEnv(t, 0.01, 1)
	tokRL := issueF18Token(t, guardRL, "tenant-rl", "u-rl", []string{"viewer"})
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/audit", nil)
		req.Header.Set("Authorization", "Bearer "+tokRL)
		rec := httptest.NewRecorder()
		muxRL.ServeHTTP(rec, req)
		if i == 1 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 on burst overflow, got %d", rec.Code)
		}
	}
}
