package f17storage

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	bolt "go.etcd.io/bbolt"
)

func newF17TestEnv(t *testing.T, rate float64, burst int) (*bolt.DB, *Repository, *auth.Guard, *http.ServeMux, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "f17.db")
	db, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("open bolt: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	secret := []byte("f17-master-secret-0123456789abcd")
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
	h := NewHandler(repo, guard, idem, ratelimit.NewLimiter(rate, burst))
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	return db, repo, guard, mux, dbPath
}

func issueF17Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles []string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func TestUnitTenantHashDeterminismAndRange(t *testing.T) {
	b1 := TenantHashBucket("tenant-alpha", 16)
	b2 := TenantHashBucket("tenant-alpha", 16)
	if b1 != b2 || b1 < 0 || b1 >= 16 {
		t.Fatalf("expected deterministic bucket in [0,15], got %d vs %d", b1, b2)
	}
}

func TestIntegrationPersistenceBackupVerifyOptimisticLockAndSoftDelete(t *testing.T) {
	db, repo, _, _, dbPath := newF17TestEnv(t, 100, 100)

	p, err := repo.UpsertPartition("tenant-a", UpsertPartitionRequest{
		PartitionID:      "p-2026-12",
		TableName:        "vpn_sessions",
		HashModulus:      16,
		RangeStart:       "2026-12-01T00:00:00Z",
		RangeEnd:         "2027-01-01T00:00:00Z",
		RowCountEstimate: 50000000,
		ObjectStoreURI:   "s3://vipro-backups/p-2026-12.parquet",
	})
	if err != nil || p.Version != 1 {
		t.Fatalf("upsert failed: %+v err=%v", p, err)
	}

	// Optimistic lock mismatch
	_, err = repo.UpsertPartition("tenant-a", UpsertPartitionRequest{
		PartitionID:     "p-2026-12",
		TableName:       "vpn_sessions",
		RangeStart:      "2026-12-01T00:00:00Z",
		RangeEnd:        "2027-01-01T00:00:00Z",
		ExpectedVersion: 9,
	})
	if err != ErrVersionConflict {
		t.Fatalf("expected ErrVersionConflict, got %v", err)
	}

	// Signed backup verification
	m, err := repo.CreateBackup("tenant-a", CreateBackupRequest{
		BackupID:       "bk-001",
		PartitionID:    "p-2026-12",
		ObjectStoreURI: "s3://vipro-backups/p-2026-12.tar.zst",
		PayloadSample:  "snapshot-header-v1",
		SizeBytes:      1048576,
	})
	if err != nil || !repo.VerifyBackup(m) {
		t.Fatalf("expected valid signed backup, got %+v err=%v", m, err)
	}

	// Soft-delete & non-resurrection
	if err := repo.SoftDeletePartition("tenant-a", "p-2026-12"); err != nil {
		t.Fatalf("soft delete: %v", err)
	}
	_, err = repo.UpsertPartition("tenant-a", UpsertPartitionRequest{
		PartitionID: "p-2026-12",
		TableName:   "vpn_sessions",
		RangeStart:  "2026-12-01T00:00:00Z",
		RangeEnd:    "2027-01-01T00:00:00Z",
	})
	if err != ErrDeletedRecord {
		t.Fatalf("expected ErrDeletedRecord, got %v", err)
	}

	// Create second partition and verify survival across bbolt reopen
	_, err = repo.UpsertPartition("tenant-a", UpsertPartitionRequest{
		PartitionID:    "p-2027-01",
		TableName:      "vpn_sessions",
		RangeStart:     "2027-01-01T00:00:00Z",
		RangeEnd:       "2027-02-01T00:00:00Z",
		ObjectStoreURI: "gs://vipro-backups/p-2027-01.parquet",
	})
	if err != nil {
		t.Fatalf("upsert p2: %v", err)
	}
	_ = db.Close()

	db2, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer db2.Close()
	repo2, err := NewRepository(db2, []byte("f17-master-secret-0123456789abcd"))
	if err != nil {
		t.Fatalf("repo2: %v", err)
	}
	active, err := repo2.ListPartitions("tenant-a", "vpn_sessions")
	if err != nil || len(active) != 1 || active[0].PartitionID != "p-2027-01" {
		t.Fatalf("expected only p-2027-01 after reopen, got %+v", active)
	}
}

func TestHTTPContractAuthRBACIdempotencyTenantIsolationAndRateLimit(t *testing.T) {
	_, _, guard, mux, _ := newF17TestEnv(t, 100, 100)
	tokA := issueF17Token(t, guard, "tenant-a", "op-a", []string{"operator"})
	tokViewer := issueF17Token(t, guard, "tenant-a", "vw-a", []string{"viewer"})
	tokB := issueF17Token(t, guard, "tenant-b", "op-b", []string{"operator"})

	// 1. Missing auth -> 401
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, CanonicalRoute+"/partitions", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}

	// 2. Spoofed x-tenant-id -> 401
	rSpoof := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/partitions", nil)
	rSpoof.Header.Set("Authorization", "Bearer "+tokA)
	rSpoof.Header.Set("x-tenant-id", "tenant-b")
	wSpoof := httptest.NewRecorder()
	mux.ServeHTTP(wSpoof, rSpoof)
	if wSpoof.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed header, got %d", wSpoof.Code)
	}

	// 3. Viewer cannot POST -> 403
	body := `{"partition_id":"p1","table_name":"events","range_start":"2026-12-01T00:00:00Z","range_end":"2027-01-01T00:00:00Z","object_store_uri":"s3://b/p1"}`
	rV := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/partitions", bytes.NewBufferString(body))
	rV.Header.Set("Authorization", "Bearer "+tokViewer)
	wV := httptest.NewRecorder()
	mux.ServeHTTP(wV, rV)
	if wV.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", wV.Code)
	}

	// 4. Operator POST with Idempotency-Key -> 201 + no-store
	rC := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/partitions", bytes.NewBufferString(body))
	rC.Header.Set("Authorization", "Bearer "+tokA)
	rC.Header.Set("Idempotency-Key", "idem-f17-1")
	wC := httptest.NewRecorder()
	mux.ServeHTTP(wC, rC)
	if wC.Code != http.StatusCreated || wC.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 + no-store, got %d", wC.Code)
	}

	// 5. Idempotency conflict -> 409
	rConf := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/partitions", bytes.NewBufferString(`{"partition_id":"p1","table_name":"mutated","range_start":"2026-12-01T00:00:00Z","range_end":"2027-01-01T00:00:00Z"}`))
	rConf.Header.Set("Authorization", "Bearer "+tokA)
	rConf.Header.Set("Idempotency-Key", "idem-f17-1")
	wConf := httptest.NewRecorder()
	mux.ServeHTTP(wConf, rConf)
	if wConf.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", wConf.Code)
	}

	// 6. Cross-tenant isolation on alias route
	rB := httptest.NewRequest(http.MethodGet, AliasRoute+"/partitions", nil)
	rB.Header.Set("Authorization", "Bearer "+tokB)
	wB := httptest.NewRecorder()
	mux.ServeHTTP(wB, rB)
	if wB.Code != http.StatusOK || !bytes.Contains(wB.Body.Bytes(), []byte(`"count":0`)) {
		t.Fatalf("expected 0 partitions for tenant-b, got %d %s", wB.Code, wB.Body.String())
	}

	// 7. Rate limit -> 429
	_, _, guardRL, muxRL, _ := newF17TestEnv(t, 0.01, 1)
	tokRL := issueF17Token(t, guardRL, "tenant-rl", "u-rl", []string{"viewer"})
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/partitions", nil)
		req.Header.Set("Authorization", "Bearer "+tokRL)
		rec := httptest.NewRecorder()
		muxRL.ServeHTTP(rec, req)
		if i == 1 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 on rate limit, got %d", rec.Code)
		}
	}
}
