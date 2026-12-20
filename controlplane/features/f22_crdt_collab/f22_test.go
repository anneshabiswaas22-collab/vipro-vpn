package f22crdt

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

func newF22TestEnv(t *testing.T, rate float64, burst int) (*bolt.DB, *Repository, *auth.Guard, *http.ServeMux, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "f22.db")
	db, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("open bolt: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	secret := []byte("f22-crdt-master-secret-012345678")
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

func issueF22Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles []string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func TestUnitCRDTCommutativeAssociativeIdempotentConvergence(t *testing.T) {
	a := map[string]CRDTEntry{"dns": {Value: "1.1.1.1", Lamport: 2, ReplicaID: "r1"}}
	b := map[string]CRDTEntry{"dns": {Value: "9.9.9.9", Lamport: 2, ReplicaID: "r2"}, "mtu": {Value: "1420", Lamport: 1, ReplicaID: "r2"}}

	m1, sv1 := map[string]CRDTEntry{}, map[string]uint64{}
	MergeCRDT(m1, a, sv1)
	MergeCRDT(m1, b, sv1)

	m2, sv2 := map[string]CRDTEntry{}, map[string]uint64{}
	MergeCRDT(m2, b, sv2)
	MergeCRDT(m2, a, sv2)
	MergeCRDT(m2, a, sv2) // idempotent replay

	if computeSnapshotHash(m1) != computeSnapshotHash(m2) || m1["dns"].Value != "9.9.9.9" {
		t.Fatalf("CRDT failed convergence: m1=%+v m2=%+v", m1, m2)
	}
}

func TestIntegrationPersistenceOptimisticLockNonResurrectionAndPresence(t *testing.T) {
	db, repo, _, _, dbPath := newF22TestEnv(t, 100, 100)

	snap, err := repo.ApplyDelta("tenant-a", ApplyDeltaRequest{
		DocID:        "routing-policy-1",
		ReplicaID:    "ed-1",
		DeltaEntries: map[string]CRDTEntry{"exit": {Value: "fra-01", Lamport: 1, ReplicaID: "ed-1"}},
	}, "HEALTHY")
	if err != nil || snap.Version != 1 {
		t.Fatalf("apply delta: %+v err=%v", snap, err)
	}

	// Optimistic lock mismatch
	_, err = repo.ApplyDelta("tenant-a", ApplyDeltaRequest{
		DocID:           "routing-policy-1",
		DeltaEntries:    map[string]CRDTEntry{"exit": {Value: "sin-01", Lamport: 2, ReplicaID: "ed-2"}},
		ExpectedVersion: 77,
	}, "HEALTHY")
	if err != ErrVersionConflict {
		t.Fatalf("expected ErrVersionConflict, got %v", err)
	}

	// Soft-delete + non-resurrection
	if err := repo.SoftDeleteSnapshot("tenant-a", "routing-policy-1"); err != nil {
		t.Fatalf("soft delete: %v", err)
	}
	_, err = repo.ApplyDelta("tenant-a", ApplyDeltaRequest{
		DocID:        "routing-policy-1",
		DeltaEntries: map[string]CRDTEntry{"exit": {Value: "nope", Lamport: 3, ReplicaID: "ed-1"}},
	}, "HEALTHY")
	if err != ErrDeletedRecord {
		t.Fatalf("expected ErrDeletedRecord, got %v", err)
	}

	// Persist doc-2 + presence and reopen
	_, _ = repo.ApplyDelta("tenant-a", ApplyDeltaRequest{
		DocID:        "doc-2",
		DeltaEntries: map[string]CRDTEntry{"k": {Value: "v", Lamport: 1, ReplicaID: "ed-1"}},
	}, "HEALTHY")
	_, _ = repo.UpdatePresence("tenant-a", "alice", PresenceHeartbeatRequest{DocID: "doc-2", CursorPos: 12, Status: "editing"})
	_ = db.Close()

	db2, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer db2.Close()
	repo2, err := NewRepository(db2, []byte("f22-crdt-master-secret-012345678"))
	if err != nil {
		t.Fatalf("repo2: %v", err)
	}
	got, err := repo2.GetSnapshot("tenant-a", "doc-2")
	if err != nil || got.Entries["k"].Value != "v" {
		t.Fatalf("expected doc-2 after reopen, got %+v err=%v", got, err)
	}
	editors, err := repo2.ListActivePresence("tenant-a", "doc-2")
	if err != nil || len(editors) != 1 || editors[0].ActorID != "alice" {
		t.Fatalf("expected alice active presence, got %+v err=%v", editors, err)
	}
}

func TestHTTPContractAuthTenantIsolationDegradedOWN06AndRateLimit(t *testing.T) {
	_, _, guard, mux, _ := newF22TestEnv(t, 100, 100)
	tokA := issueF22Token(t, guard, "tenant-a", "ed-a", []string{"operator"})
	tokB := issueF22Token(t, guard, "tenant-b", "ed-b", []string{"viewer"})

	// 1. Missing auth -> 401
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, CanonicalRoute+"/snapshots/doc-1", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}

	// 2. Spoofed x-tenant-id -> 401
	rSpoof := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/snapshots/doc-1", nil)
	rSpoof.Header.Set("Authorization", "Bearer "+tokA)
	rSpoof.Header.Set("x-tenant-id", "tenant-b")
	wSpoof := httptest.NewRecorder()
	mux.ServeHTTP(wSpoof, rSpoof)
	if wSpoof.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed header, got %d", wSpoof.Code)
	}

	// 3. Apply delta with Idempotency-Key -> 201 + no-store
	body := `{"doc_id":"doc-1","replica_id":"r1","delta_entries":{"route":{"value":"wireguard","lamport":1,"replica_id":"r1"}}}`
	rPost := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/deltas", bytes.NewBufferString(body))
	rPost.Header.Set("Authorization", "Bearer "+tokA)
	rPost.Header.Set("Idempotency-Key", "idem-f22-1")
	wPost := httptest.NewRecorder()
	mux.ServeHTTP(wPost, rPost)
	if wPost.Code != http.StatusCreated || wPost.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 + no-store, got %d", wPost.Code)
	}

	// 4. Idempotency conflict -> 409
	rConf := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/deltas", bytes.NewBufferString(`{"doc_id":"doc-1","replica_id":"r2","delta_entries":{"route":{"value":"altered","lamport":2,"replica_id":"r2"}}}`))
	rConf.Header.Set("Authorization", "Bearer "+tokA)
	rConf.Header.Set("Idempotency-Key", "idem-f22-1")
	wConf := httptest.NewRecorder()
	mux.ServeHTTP(wConf, rConf)
	if wConf.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", wConf.Code)
	}

	// 5. Cross-tenant isolation: tenant-b cannot read tenant-a snapshot (404)
	rB := httptest.NewRequest(http.MethodGet, AliasRoute+"/snapshots/doc-1", nil)
	rB.Header.Set("Authorization", "Bearer "+tokB)
	wB := httptest.NewRecorder()
	mux.ServeHTTP(wB, rB)
	if wB.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant isolation, got %d", wB.Code)
	}

	// 6. Degraded OWN-06 upstream returns 202 + OWN06_PROVIDER_UNAVAILABLE
	failOwn06 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failOwn06.Close()
	dBody, _ := json.Marshal(ApplyDeltaRequest{
		DocID:        "doc-degraded",
		ReplicaID:    "r1",
		DeltaEntries: map[string]CRDTEntry{"k": {Value: "v", Lamport: 1, ReplicaID: "r1"}},
		UpstreamURL:  failOwn06.URL,
	})
	rDeg := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/deltas", bytes.NewReader(dBody))
	rDeg.Header.Set("Authorization", "Bearer "+tokA)
	wDeg := httptest.NewRecorder()
	mux.ServeHTTP(wDeg, rDeg)
	if wDeg.Code != http.StatusAccepted || !bytes.Contains(wDeg.Body.Bytes(), []byte(ProviderUnavailable)) {
		t.Fatalf("expected 202 + %s, got %d %s", ProviderUnavailable, wDeg.Code, wDeg.Body.String())
	}

	// 7. Rate limit -> 429
	_, _, guardRL, muxRL, _ := newF22TestEnv(t, 0.01, 1)
	tokRL := issueF22Token(t, guardRL, "tenant-rl", "u-rl", []string{"viewer"})
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/presence?doc_id=doc-1", nil)
		req.Header.Set("Authorization", "Bearer "+tokRL)
		rec := httptest.NewRecorder()
		muxRL.ServeHTTP(rec, req)
		if i == 1 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 on burst overflow, got %d", rec.Code)
		}
	}
}
