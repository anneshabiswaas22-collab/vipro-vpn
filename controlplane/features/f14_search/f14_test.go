package f14search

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

func newTestEnv(t *testing.T, rate float64, burst int) (*bolt.DB, *Repository, *Service, *auth.Guard, *http.ServeMux, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "f14.db")
	db, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("open bolt: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	secret := []byte("0123456789abcdef0123456789abcdef")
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
	limiter := ratelimit.NewLimiter(rate, burst)
	h := NewHandler(svc, guard, idem, limiter)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	return db, repo, svc, guard, mux, dbPath
}

func issueToken(t *testing.T, g *auth.Guard, tenantID, actorID string, roles []string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{
		TenantID: tenantID,
		ActorID:  actorID,
		Roles:    roles,
	}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func TestUnitQuantizeCosineAndRRF(t *testing.T) {
	qA, scaleA := QuantizeInt8([]float64{1.0, 0.0, 0.5, -0.5})
	qB, _ := QuantizeInt8([]float64{1.0, 0.0, 0.5, -0.5})
	if scaleA <= 0 {
		t.Fatalf("expected positive scale, got %f", scaleA)
	}
	sim := CosineInt8(qA, qB)
	if sim < 0.99 {
		t.Fatalf("expected identical vector cosine >= 0.99, got %f", sim)
	}

	docs := []SearchDocument{
		{DocID: "d1", IndexName: "vpn", Title: "WireGuard tunnel latency", Body: "fast kernel vpn routing", EmbeddingInt8: qA},
		{DocID: "d2", IndexName: "vpn", Title: "DNS leak protection", Body: "encrypted doh resolver", EmbeddingInt8: []int8{0, 127, 0, 0}},
	}
	hits := ComputeHybridRRF(docs, "wireguard latency", []float64{1.0, 0.0, 0.5, -0.5}, 5, DefaultRRFK)
	if len(hits) != 2 || hits[0].DocID != "d1" {
		t.Fatalf("expected d1 ranked first via RRF, got %+v", hits)
	}
	if hits[0].RRFScore <= hits[1].RRFScore {
		t.Fatalf("expected strictly higher RRF score for d1: %+v", hits)
	}
}

func TestIntegrationPersistenceIdempotencyOptimisticLockAndSoftDelete(t *testing.T) {
	db, repo, _, _, _, dbPath := newTestEnv(t, 100, 100)

	doc, err := repo.UpsertDocument("tenant-a", IndexDocumentRequest{
		DocID:     "doc-1",
		IndexName: "nodes",
		Title:     "Frankfurt WireGuard Exit",
		Body:      "Low latency European VPN exit node",
		Embedding: []float64{0.9, 0.1, 0.2, 0.0},
	})
	if err != nil || doc.Version != 1 {
		t.Fatalf("initial upsert failed: doc=%+v err=%v", doc, err)
	}

	// Optimistic lock mismatch must return ErrVersionConflict
	_, err = repo.UpsertDocument("tenant-a", IndexDocumentRequest{
		DocID:           "doc-1",
		IndexName:       "nodes",
		Title:           "Stale update",
		Body:            "Should fail",
		ExpectedVersion: 99,
	})
	if err == nil {
		t.Fatalf("expected optimistic lock conflict")
	}

	// Soft-delete and ensure non-resurrection
	if err := repo.SoftDeleteDocument("tenant-a", "doc-1"); err != nil {
		t.Fatalf("soft delete failed: %v", err)
	}
	_, err = repo.UpsertDocument("tenant-a", IndexDocumentRequest{
		DocID:     "doc-1",
		IndexName: "nodes",
		Title:     "Resurrect attempt",
		Body:      "Must fail",
	})
	if err != ErrDeletedRecord {
		t.Fatalf("expected ErrDeletedRecord on resurrection, got %v", err)
	}

	// Store second doc and verify survival across bbolt reopen
	_, err = repo.UpsertDocument("tenant-a", IndexDocumentRequest{
		DocID:     "doc-2",
		IndexName: "nodes",
		Title:     "Singapore Sing-Box Relay",
		Body:      "Reality TLS relay",
		Embedding: []float64{0.2, 0.8, 0.1, 0.3},
	})
	if err != nil {
		t.Fatalf("upsert doc-2: %v", err)
	}
	outboxCount, err := repo.OutboxCount("tenant-a")
	if err != nil || outboxCount < 3 {
		t.Fatalf("expected >= 3 signed CloudEvents in outbox, got %d (err=%v)", outboxCount, err)
	}
	_ = db.Close()

	reopened, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("reopen bolt: %v", err)
	}
	defer reopened.Close()
	repo2, err := NewRepository(reopened, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("new repo2: %v", err)
	}
	active, err := repo2.ListActiveDocuments("tenant-a", "nodes")
	if err != nil || len(active) != 1 || active[0].DocID != "doc-2" {
		t.Fatalf("expected only doc-2 after reopen, got %+v (err=%v)", active, err)
	}
}

func TestHTTPContractAuthTenantIsolationIdempotencyRateLimitAndDegradedSync(t *testing.T) {
	_, _, _, guard, mux, _ := newTestEnv(t, 100, 100)
	tokA := issueToken(t, guard, "tenant-a", "user-a", []string{"operator"})
	tokB := issueToken(t, guard, "tenant-b", "user-b", []string{"operator"})

	// 1. Unauthenticated request -> 401
	req := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/documents", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", rec.Code)
	}

	// 2. Spoofed x-tenant-id header -> 403
	reqSpoof := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/documents", nil)
	reqSpoof.Header.Set("Authorization", "Bearer "+tokA)
	reqSpoof.Header.Set("x-tenant-id", "tenant-b")
	recSpoof := httptest.NewRecorder()
	mux.ServeHTTP(recSpoof, reqSpoof)
	if recSpoof.Code != http.StatusUnauthorized {
		t.Fatalf("expected 403 on spoofed x-tenant-id, got %d", recSpoof.Code)
	}

	// 3. Create document with Idempotency-Key -> 201 + Cache-Control: no-store
	body := `{"doc_id":"k1","index_name":"routes","title":"Tokyo Split Tunnel","body":"low latency japan route","embedding":[0.8,0.2,0.1,0.4]}`
	reqCreate := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/documents", bytes.NewBufferString(body))
	reqCreate.Header.Set("Authorization", "Bearer "+tokA)
	reqCreate.Header.Set("Idempotency-Key", "idem-f14-1")
	recCreate := httptest.NewRecorder()
	mux.ServeHTTP(recCreate, reqCreate)
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", recCreate.Code, recCreate.Body.String())
	}
	if recCreate.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store")
	}

	// 4. Replay same Idempotency-Key with different payload -> 409 Conflict
	badBody := `{"doc_id":"k1","index_name":"routes","title":"Mutated","body":"different","embedding":[0.1,0.9,0.0,0.0]}`
	reqConflict := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/documents", bytes.NewBufferString(badBody))
	reqConflict.Header.Set("Authorization", "Bearer "+tokA)
	reqConflict.Header.Set("Idempotency-Key", "idem-f14-1")
	recConflict := httptest.NewRecorder()
	mux.ServeHTTP(recConflict, reqConflict)
	if recConflict.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency conflict, got %d", recConflict.Code)
	}

	// 5. Cross-tenant isolation: tenant-b query must see 0 hits for tenant-a docs
	qBody := `{"index_name":"routes","query_text":"tokyo split tunnel","query_embedding":[0.8,0.2,0.1,0.4],"top_k":5}`
	reqQB := httptest.NewRequest(http.MethodPost, AliasRoute+"/query", bytes.NewBufferString(qBody))
	reqQB.Header.Set("Authorization", "Bearer "+tokB)
	recQB := httptest.NewRecorder()
	mux.ServeHTTP(recQB, reqQB)
	if recQB.Code != http.StatusOK {
		t.Fatalf("expected 200 for tenant-b query, got %d", recQB.Code)
	}
	var respB HybridQueryResponse
	_ = json.Unmarshal(recQB.Body.Bytes(), &respB)
	if len(respB.Hits) != 0 {
		t.Fatalf("expected strict tenant isolation (0 hits for tenant-b), got %d", len(respB.Hits))
	}

	// 6. tenant-a query returns hit within <45ms SLA
	reqQA := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/query", bytes.NewBufferString(qBody))
	reqQA.Header.Set("Authorization", "Bearer "+tokA)
	recQA := httptest.NewRecorder()
	mux.ServeHTTP(recQA, reqQA)
	var respA HybridQueryResponse
	_ = json.Unmarshal(recQA.Body.Bytes(), &respA)
	if len(respA.Hits) != 1 || respA.Hits[0].DocID != "k1" || respA.ElapsedMs >= 45.0 {
		t.Fatalf("unexpected tenant-a query result: %+v", respA)
	}

	// 7. Degraded OWN-07 upstream returns 202 with OWN07_PROVIDER_UNAVAILABLE
	failingUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failingUpstream.Close()

	syncBody, _ := json.Marshal(SyncTriggerRequest{
		CheckpointID: "cp-1",
		IndexName:    "routes",
		CursorToken:  "cur-001",
		UpstreamURL:  failingUpstream.URL,
	})
	reqSync := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/sync", bytes.NewReader(syncBody))
	reqSync.Header.Set("Authorization", "Bearer "+tokA)
	recSync := httptest.NewRecorder()
	mux.ServeHTTP(recSync, reqSync)
	if recSync.Code != http.StatusAccepted {
		t.Fatalf("expected 202 degraded sync response, got %d (%s)", recSync.Code, recSync.Body.String())
	}
	if !bytes.Contains(recSync.Body.Bytes(), []byte(ProviderUnavailable)) {
		t.Fatalf("expected %s in degraded response: %s", ProviderUnavailable, recSync.Body.String())
	}

	// 8. Rate limiter enforcement -> 429
	_, _, _, guardRL, muxRL, _ := newTestEnv(t, 0.01, 1)
	tokRL := issueToken(t, guardRL, "tenant-rl", "user-rl", []string{"viewer"})
	for i := 0; i < 2; i++ {
		r := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/checkpoints", nil)
		r.Header.Set("Authorization", "Bearer "+tokRL)
		w := httptest.NewRecorder()
		muxRL.ServeHTTP(w, r)
		if i == 1 && w.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 on second burst request, got %d", w.Code)
		}
	}
}
