package f13cloudevents

import (
	"bytes"
	"context"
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

func setupF13(t *testing.T, burst int) (*http.ServeMux, *auth.Guard, *Service, *Repository) {
	t.Helper()
	db, err := bolt.Open(filepath.Join(t.TempDir(), "f13.db"), 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("bolt.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	secret := []byte("0123456789abcdef0123456789abcdef-f13-secret")
	guard, _ := auth.NewGuard(db, secret)
	idem, _ := idempotency.NewStore(db)
	repo, _ := NewRepository(db)
	client := resilienthttp.NewClient(resilienthttp.Config{
		ProviderCode:         ProviderUnavailableCode,
		MaxRetries:           1,
		FailureLimit:         3,
		BaseBackoff:          2 * time.Millisecond,
		AllowLoopbackForTest: true,
	})
	svc, _ := NewService(repo, secret, client, true)
	h := NewHandler(svc, repo, guard, idem, ratelimit.NewLimiter(10, burst))
	mux := http.NewServeMux()
	h.Register(mux)
	return mux, guard, svc, repo
}

func TestF13UnitDAGCycleAndHMACAndDLQ(t *testing.T) {
	_, _, svc, _ := setupF13(t, 20)

	if err := ValidateWorkflowDAG([]WorkflowEdge{{From: "a", To: "b"}, {From: "b", To: "c"}}); err != nil {
		t.Fatalf("valid DAG rejected: %v", err)
	}
	if err := ValidateWorkflowDAG([]WorkflowEdge{{From: "a", To: "b"}, {From: "b", To: "a"}}); err == nil {
		t.Fatal("cyclic DAG accepted")
	}

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failSrv.Close()

	rec, err := svc.Enqueue("tenant-a", EnqueueRequest{
		ID:          "ce-dlq-1",
		TargetURL:   failSrv.URL,
		Data:        json.RawMessage(`{"event":"tunnel.up"}`),
		MaxAttempts: 2,
	})
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if !svc.VerifySignature(rec) {
		t.Fatal("HMAC signature failed verification")
	}

	r1, err := svc.Dispatch(context.Background(), "tenant-a", "ce-dlq-1")
	if err != nil || r1.Status != StatusDegraded {
		t.Fatalf("expected degraded after 1st failure, got status=%s err=%v", r1.Status, err)
	}
	r2, err := svc.Dispatch(context.Background(), "tenant-a", "ce-dlq-1")
	if err != nil || r2.Status != StatusDLQ {
		t.Fatalf("expected dlq after max attempts, got status=%s err=%v", r2.Status, err)
	}
}

func TestF13IntegrationAuthIDORCycleIdempotencyAndRateLimit(t *testing.T) {
	mux, guard, _, _ := setupF13(t, 10)
	adminTok, _ := guard.IssueSessionToken(auth.Principal{TenantID: "tenant-a", ActorID: "admin", Roles: []string{"admin"}}, time.Hour)
	otherTok, _ := guard.IssueSessionToken(auth.Principal{TenantID: "tenant-b", ActorID: "admin-b", Roles: []string{"admin"}}, time.Hour)

	// 401
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, CanonicalRoute, nil))
	if rr.Code != http.StatusUnauthorized || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 401+no-store, got %d", rr.Code)
	}

	// 403 IDOR
	reqIDOR := httptest.NewRequest(http.MethodGet, CanonicalRoute+"?tenant_id=tenant-b", nil)
	reqIDOR.Header.Set("Authorization", "Bearer "+adminTok)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, reqIDOR)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 IDOR, got %d", rr.Code)
	}

	// 400 cycle rejection
	cycleBody := `{"id":"ce-cyc","target_url":"http://127.0.0.1:9999/hook","workflow_edges":[{"from":"s1","to":"s2"},{"from":"s2","to":"s1"}],"data":{"ok":true}}`
	reqCyc := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(cycleBody))
	reqCyc.Header.Set("Authorization", "Bearer "+adminTok)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, reqCyc)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on workflow cycle, got %d", rr.Code)
	}

	// 201 valid enqueue + Idempotency-Key
	okBody := `{"id":"ce-ok-1","target_url":"http://127.0.0.1:9999/hook","workflow_edges":[{"from":"s1","to":"s2"}],"data":{"ok":true}}`
	reqOk := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(okBody))
	reqOk.Header.Set("Authorization", "Bearer "+adminTok)
	reqOk.Header.Set("Idempotency-Key", "idem-f13-1")
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, reqOk)
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rr.Code, rr.Body.String())
	}

	// 409 idempotency conflict
	reqConflict := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(`{"id":"ce-ok-2","target_url":"http://127.0.0.1:9999/hook","data":{"ok":false}}`))
	reqConflict.Header.Set("Authorization", "Bearer "+adminTok)
	reqConflict.Header.Set("Idempotency-Key", "idem-f13-1")
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, reqConflict)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 idempotency conflict, got %d", rr.Code)
	}

	// Tenant-B sees 0 items
	reqOther := httptest.NewRequest(http.MethodGet, AliasRoute, nil)
	reqOther.Header.Set("Authorization", "Bearer "+otherTok)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, reqOther)
	var listOther struct {
		Items []OutboxRecord `json:"items"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &listOther)
	if len(listOther.Items) != 0 {
		t.Fatalf("tenant-b saw tenant-a outbox items: %d", len(listOther.Items))
	}

	// Soft-delete + non-resurrection
	reqDel := httptest.NewRequest(http.MethodDelete, AliasRoute, bytes.NewBufferString(`{"id":"ce-ok-1","version":1}`))
	reqDel.Header.Set("Authorization", "Bearer "+adminTok)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, reqDel)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 delete, got %d", rr.Code)
	}

	reqRes := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(okBody))
	reqRes.Header.Set("Authorization", "Bearer "+adminTok)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, reqRes)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 non-resurrection, got %d", rr.Code)
	}
}

func TestF13RateLimitAndUIContract(t *testing.T) {
	mux, guard, _, _ := setupF13(t, 1)
	tok, _ := guard.IssueSessionToken(auth.Principal{TenantID: "t-rl", ActorID: "u1", Roles: []string{"viewer"}}, time.Hour)

	req1 := httptest.NewRequest(http.MethodGet, CanonicalRoute, nil)
	req1.Header.Set("Authorization", "Bearer "+tok)
	rr1 := httptest.NewRecorder()
	mux.ServeHTTP(rr1, req1)
	if rr1.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr1.Code)
	}

	req2 := httptest.NewRequest(http.MethodGet, CanonicalRoute, nil)
	req2.Header.Set("Authorization", "Bearer "+tok)
	rr2 := httptest.NewRecorder()
	mux.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", rr2.Code)
	}
}
