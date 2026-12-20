package f15cisuite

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
	bolt "go.etcd.io/bbolt"
)

func newF15TestEnv(t *testing.T, rate float64, burst int) (*bolt.DB, *Repository, *auth.Guard, *http.ServeMux, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "f15.db")
	db, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("open bolt: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	secret := []byte("abcdef0123456789abcdef0123456789")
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

func issueF15Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles []string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func TestUnitDriftIDORAndPercentiles(t *testing.T) {
	base := map[string]string{"id": "string", "latency_ms": "number", "status": "string"}
	cand := map[string]string{"id": "string", "latency_ms": "string"}
	drifts := DetectSchemaDrift(base, cand)
	if len(drifts) != 2 {
		t.Fatalf("expected 2 breaking drifts, got %v", drifts)
	}

	ok, fails := AuditIDORMatrix([]IDORProbeResult{
		{Route: "/api/v2/nodes", Method: "GET", ExpectedStatus: 403, ActualStatus: 403},
		{Route: "/api/v2/keys", Method: "GET", ExpectedStatus: 403, ActualStatus: 200},
	})
	if ok || len(fails) != 1 {
		t.Fatalf("expected 1 IDOR failure, got ok=%v fails=%v", ok, fails)
	}

	p95 := ComputePercentile([]float64{10, 20, 30, 40, 50, 60, 70, 80, 90, 100}, 95)
	if p95 != 100 {
		t.Fatalf("expected P95=100, got %.2f", p95)
	}
}

func TestIntegrationLedgerChainPersistenceTamperAndNonResurrection(t *testing.T) {
	db, repo, _, _, dbPath := newF15TestEnv(t, 100, 100)

	s1, err := repo.EvaluateAndRecord("tenant-1", EvaluateSuiteRequest{
		SnapshotID:      "snap-001",
		SuiteName:       "nightly-regression",
		BaselineSchema:  map[string]string{"route": "string"},
		CandidateSchema: map[string]string{"route": "string"},
		IDORProbes:      []IDORProbeResult{{Route: "/v2/a", Method: "GET", ExpectedStatus: 403, ActualStatus: 403}},
		LatencySamples:  []float64{12.5, 14.0, 18.2, 22.1},
		SLAThresholdMs:  45.0,
	})
	if err != nil || s1.Status != "PASSED" || s1.PrevLedgerHash != GenesisHash {
		t.Fatalf("unexpected snap-001: %+v err=%v", s1, err)
	}

	time.Sleep(2 * time.Millisecond)
	s2, err := repo.EvaluateAndRecord("tenant-1", EvaluateSuiteRequest{
		SnapshotID:      "snap-002",
		SuiteName:       "nightly-regression",
		BaselineSchema:  map[string]string{"route": "string"},
		CandidateSchema: map[string]string{"route": "number"},
		IDORProbes:      []IDORProbeResult{{Route: "/v2/a", Method: "GET", ExpectedStatus: 403, ActualStatus: 403}},
		LatencySamples:  []float64{10.0, 12.0},
		SLAThresholdMs:  45.0,
	})
	if err != nil || s2.Status != "FAILED" || s2.PrevLedgerHash != s1.LedgerHash {
		t.Fatalf("expected chained FAILED snap-002, got %+v err=%v", s2, err)
	}

	// Verify ledger chain is valid
	ver, err := repo.VerifyLedgerChain("tenant-1")
	if err != nil || !ver.Valid || ver.CheckedCount != 2 {
		t.Fatalf("expected valid 2-entry chain, got %+v err=%v", ver, err)
	}

	// Soft delete snap-001 and verify non-resurrection
	if err := repo.SoftDeleteSnapshot("tenant-1", "snap-001"); err != nil {
		t.Fatalf("soft delete failed: %v", err)
	}
	_, err = repo.EvaluateAndRecord("tenant-1", EvaluateSuiteRequest{
		SnapshotID: "snap-001",
		SuiteName:  "resurrect",
	})
	if err != ErrDeletedRecord {
		t.Fatalf("expected ErrDeletedRecord, got %v", err)
	}

	// Close & reopen to verify real disk persistence
	_ = db.Close()
	db2, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("reopen bolt: %v", err)
	}
	defer db2.Close()
	repo2, err := NewRepository(db2, []byte("abcdef0123456789abcdef0123456789"))
	if err != nil {
		t.Fatalf("repo2: %v", err)
	}
	active, err := repo2.ListSnapshots("tenant-1")
	if err != nil || len(active) != 1 || active[0].SnapshotID != "snap-002" {
		t.Fatalf("expected only snap-002 active after reopen, got %+v", active)
	}

	// Tamper with stored snapshot in bbolt and ensure VerifyLedgerChain catches it
	_ = db2.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketSnapshots))
		k := snapshotKey("tenant-1", "snap-002")
		var cur QualitySnapshot
		_ = json.Unmarshal(b.Get(k), &cur)
		cur.Status = "PASSED"
		raw, _ := json.Marshal(cur)
		return b.Put(k, raw)
	})
	tampered, err := repo2.VerifyLedgerChain("tenant-1")
	if err != nil || tampered.Valid || tampered.BrokenAtID != "snap-002" {
		t.Fatalf("expected tamper detection at snap-002, got %+v", tampered)
	}
}

func TestHTTPContractAuthTenantIsolationIdempotencyAndRateLimit(t *testing.T) {
	_, _, guard, mux, _ := newF15TestEnv(t, 100, 100)
	tokA := issueF15Token(t, guard, "tenant-a", "ci-bot-a", []string{"operator"})
	tokB := issueF15Token(t, guard, "tenant-b", "ci-bot-b", []string{"viewer"})

	// 1. Missing auth -> 401
	r401 := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/snapshots", nil)
	w401 := httptest.NewRecorder()
	mux.ServeHTTP(w401, r401)
	if w401.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w401.Code)
	}

	// 2. Spoofed x-actor-roles -> 403
	rSpoof := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/snapshots", nil)
	rSpoof.Header.Set("Authorization", "Bearer "+tokA)
	rSpoof.Header.Set("x-actor-roles", "admin")
	wSpoof := httptest.NewRecorder()
	mux.ServeHTTP(wSpoof, rSpoof)
	if wSpoof.Code != http.StatusUnauthorized {
		t.Fatalf("expected 403 on spoofed header, got %d", wSpoof.Code)
	}

	// 3. Create snapshot with Idempotency-Key -> 201 + Cache-Control: no-store
	payload := `{"snapshot_id":"ci-1","suite_name":"pr-gate","baseline_schema":{"a":"string"},"candidate_schema":{"a":"string"},"idor_probes":[{"route":"/v2/x","method":"GET","expected_status":403,"actual_status":403}],"latency_samples_ms":[8.1,9.4,11.2],"sla_threshold_ms":45}`
	rPost := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/snapshots", bytes.NewBufferString(payload))
	rPost.Header.Set("Authorization", "Bearer "+tokA)
	rPost.Header.Set("Idempotency-Key", "idem-f15-1")
	wPost := httptest.NewRecorder()
	mux.ServeHTTP(wPost, rPost)
	if wPost.Code != http.StatusCreated || wPost.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 + no-store, got %d", wPost.Code)
	}

	// 4. Same Idempotency-Key with altered payload -> 409
	rConflict := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/snapshots", bytes.NewBufferString(`{"snapshot_id":"ci-1","suite_name":"mutated"}`))
	rConflict.Header.Set("Authorization", "Bearer "+tokA)
	rConflict.Header.Set("Idempotency-Key", "idem-f15-1")
	wConflict := httptest.NewRecorder()
	mux.ServeHTTP(wConflict, rConflict)
	if wConflict.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", wConflict.Code)
	}

	// 5. Verify ledger endpoint on alias route -> 200 valid
	rVer := httptest.NewRequest(http.MethodGet, AliasRoute+"/verify-ledger", nil)
	rVer.Header.Set("Authorization", "Bearer "+tokA)
	wVer := httptest.NewRecorder()
	mux.ServeHTTP(wVer, rVer)
	if wVer.Code != http.StatusOK || !bytes.Contains(wVer.Body.Bytes(), []byte(`"valid":true`)) {
		t.Fatalf("expected 200 valid ledger, got %d %s", wVer.Code, wVer.Body.String())
	}

	// 6. Cross-tenant isolation: tenant-b sees 0 snapshots
	rB := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/snapshots", nil)
	rB.Header.Set("Authorization", "Bearer "+tokB)
	wB := httptest.NewRecorder()
	mux.ServeHTTP(wB, rB)
	if wB.Code != http.StatusOK || !bytes.Contains(wB.Body.Bytes(), []byte(`"count":0`)) {
		t.Fatalf("expected 0 snapshots for tenant-b, got %d %s", wB.Code, wB.Body.String())
	}

	// 7. Rate limit enforcement -> 429
	_, _, guardRL, muxRL, _ := newF15TestEnv(t, 0.01, 1)
	tokRL := issueF15Token(t, guardRL, "tenant-rl", "u-rl", []string{"viewer"})
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/snapshots", nil)
		req.Header.Set("Authorization", "Bearer "+tokRL)
		rec := httptest.NewRecorder()
		muxRL.ServeHTTP(rec, req)
		if i == 1 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 on burst overflow, got %d", rec.Code)
		}
	}
}
