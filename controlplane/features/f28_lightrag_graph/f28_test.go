package f28_lightrag_graph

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

func setupF28Test(t *testing.T, own08URL string, rate float64, burst int) (*auth.Guard, *http.ServeMux) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "f28.db")
	db, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("open bbolt: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	guard, err := auth.NewGuard(db, []byte("f28-test-auth-secret-32-bytes-key!"))
	if err != nil {
		t.Fatalf("new guard: %v", err)
	}
	svc, err := NewService(Config{
		DB:              db,
		Guard:           guard,
		OWN08Endpoint:   own08URL,
		AllowLoopback:   true,
		RateLimitPerSec: rate,
		RateLimitBurst:  burst,
	})
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	mux := http.NewServeMux()
	svc.RegisterRoutes(mux)
	return guard, mux
}

func TestF28AuthFailClosedAndRBAC(t *testing.T) {
	guard, mux := setupF28Test(t, "", 25, 50)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, CanonicalRoute, nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	tok, _ := guard.IssueSessionToken(auth.Principal{TenantID: "t1", ActorID: "a1", Roles: []string{"analyst"}}, time.Hour)
	reqSpoof := httptest.NewRequest(http.MethodGet, CanonicalRoute, nil)
	reqSpoof.Header.Set("Authorization", "Bearer "+tok)
	reqSpoof.Header.Set("X-Tenant-Id", "t2")
	recSpoof := httptest.NewRecorder()
	mux.ServeHTTP(recSpoof, reqSpoof)
	if recSpoof.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed header, got %d", recSpoof.Code)
	}

	tokGuest, _ := guard.IssueSessionToken(auth.Principal{TenantID: "t1", ActorID: "g1", Roles: []string{"guest"}}, time.Hour)
	reqForbid := httptest.NewRequest(http.MethodGet, AliasRoute, nil)
	reqForbid.Header.Set("Authorization", "Bearer "+tokGuest)
	recForbid := httptest.NewRecorder()
	mux.ServeHTTP(recForbid, reqForbid)
	if recForbid.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for guest role, got %d", recForbid.Code)
	}
}

func TestF28MultiHopTraversalCRUDIdempotencyAndOptimisticLock(t *testing.T) {
	own08 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"indexed":true}`))
	}))
	defer own08.Close()

	guard, mux := setupF28Test(t, own08.URL, 50, 100)
	tok, _ := guard.IssueSessionToken(auth.Principal{TenantID: "t-graph", ActorID: "op-1", Roles: []string{"operator"}}, time.Hour)

	// Create leaf node C
	reqC := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(`{"entity_name":"Relay-FRA-01","entity_type":"exit_node","summary":"Frankfurt exit relay"}`))
	reqC.Header.Set("Authorization", "Bearer "+tok)
	reqC.Header.Set("Idempotency-Key", "idem-node-c")
	recC := httptest.NewRecorder()
	mux.ServeHTTP(recC, reqC)
	if recC.Code != http.StatusCreated {
		t.Fatalf("create C failed: %d %s", recC.Code, recC.Body.String())
	}
	var nodeC GraphEntity
	_ = json.Unmarshal(recC.Body.Bytes(), &nodeC)

	// Create intermediate node B -> C
	bodyB := `{"entity_name":"EU-Mesh-Gateway","entity_type":"gateway","summary":"Regional router","edges":[{"target_entity_id":"` + nodeC.ID + `","relation":"routes_to","weight":0.9}]}`
	reqB := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(bodyB))
	reqB.Header.Set("Authorization", "Bearer "+tok)
	reqB.Header.Set("Idempotency-Key", "idem-node-b")
	recB := httptest.NewRecorder()
	mux.ServeHTTP(recB, reqB)
	var nodeB GraphEntity
	_ = json.Unmarshal(recB.Body.Bytes(), &nodeB)

	// Create root node A -> B
	bodyA := `{"entity_name":"ZeroTrust-Policy-Alpha","entity_type":"policy","summary":"ZTNA split tunnel policy","edges":[{"target_entity_id":"` + nodeB.ID + `","relation":"enforces_on","weight":0.95}]}`
	reqA := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(bodyA))
	reqA.Header.Set("Authorization", "Bearer "+tok)
	reqA.Header.Set("Idempotency-Key", "idem-node-a")
	recA := httptest.NewRecorder()
	mux.ServeHTTP(recA, reqA)
	var nodeA GraphEntity
	_ = json.Unmarshal(recA.Body.Bytes(), &nodeA)

	// 2-hop search starting from "ZeroTrust" should reach A (hop 0), B (hop 1), and C (hop 2)
	reqSearch := httptest.NewRequest(http.MethodGet, AliasRoute+"?query=ZeroTrust", nil)
	reqSearch.Header.Set("Authorization", "Bearer "+tok)
	recSearch := httptest.NewRecorder()
	mux.ServeHTTP(recSearch, reqSearch)
	if recSearch.Code != http.StatusOK {
		t.Fatalf("search failed: %d", recSearch.Code)
	}
	var searchResp struct {
		Count int `json:"count"`
	}
	_ = json.Unmarshal(recSearch.Body.Bytes(), &searchResp)
	if searchResp.Count != 3 {
		t.Fatalf("expected 3 nodes via 2-hop traversal, got %d: %s", searchResp.Count, recSearch.Body.String())
	}

	// Idempotency replay -> 201 + X-Idempotent-Replay
	reqRep := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(bodyA))
	reqRep.Header.Set("Authorization", "Bearer "+tok)
	reqRep.Header.Set("Idempotency-Key", "idem-node-a")
	recRep := httptest.NewRecorder()
	mux.ServeHTTP(recRep, reqRep)
	if recRep.Code != http.StatusCreated || recRep.Header().Get("X-Idempotent-Replay") != "true" {
		t.Fatalf("expected replay 201, got %d", recRep.Code)
	}

	// Idempotency conflict -> 409
	reqConf := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(`{"entity_name":"Different","entity_type":"policy"}`))
	reqConf.Header.Set("Authorization", "Bearer "+tok)
	reqConf.Header.Set("Idempotency-Key", "idem-node-a")
	recConf := httptest.NewRecorder()
	mux.ServeHTTP(recConf, reqConf)
	if recConf.Code != http.StatusConflict {
		t.Fatalf("expected 409 idempotency conflict, got %d", recConf.Code)
	}

	// Optimistic lock update & stale version 409
	patch := `{"id":"` + nodeA.ID + `","version":1,"summary":"Updated ZTNA policy"}`
	reqP := httptest.NewRequest(http.MethodPatch, CanonicalRoute, bytes.NewBufferString(patch))
	reqP.Header.Set("Authorization", "Bearer "+tok)
	recP := httptest.NewRecorder()
	mux.ServeHTTP(recP, reqP)
	if recP.Code != http.StatusOK {
		t.Fatalf("expected 200 patch, got %d", recP.Code)
	}
	reqStale := httptest.NewRequest(http.MethodPatch, CanonicalRoute, bytes.NewBufferString(patch))
	reqStale.Header.Set("Authorization", "Bearer "+tok)
	recStale := httptest.NewRecorder()
	mux.ServeHTTP(recStale, reqStale)
	if recStale.Code != http.StatusConflict {
		t.Fatalf("expected 409 stale version, got %d", recStale.Code)
	}

	// Soft-delete -> 200, then GET -> 404
	reqDel := httptest.NewRequest(http.MethodDelete, CanonicalRoute+"?id="+nodeC.ID, nil)
	reqDel.Header.Set("Authorization", "Bearer "+tok)
	recDel := httptest.NewRecorder()
	mux.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusOK {
		t.Fatalf("expected 200 delete, got %d", recDel.Code)
	}
	reqGetDel := httptest.NewRequest(http.MethodGet, CanonicalRoute+"?id="+nodeC.ID, nil)
	reqGetDel.Header.Set("Authorization", "Bearer "+tok)
	recGetDel := httptest.NewRecorder()
	mux.ServeHTTP(recGetDel, reqGetDel)
	if recGetDel.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", recGetDel.Code)
	}
}

func TestF28TenantIsolationRateLimitAndDegradedFallback(t *testing.T) {
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer failing.Close()

	guard, mux := setupF28Test(t, failing.URL, 1, 2)
	tokA, _ := guard.IssueSessionToken(auth.Principal{TenantID: "tA", ActorID: "a1", Roles: []string{"admin"}}, time.Hour)
	tokB, _ := guard.IssueSessionToken(auth.Principal{TenantID: "tB", ActorID: "b1", Roles: []string{"admin"}}, time.Hour)

	req := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(`{"entity_name":"SecretNode","entity_type":"cluster","summary":"Tenant A cluster"}`))
	req.Header.Set("Authorization", "Bearer "+tokA)
	req.Header.Set("Idempotency-Key", "idem-ta-f28")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 degraded fallback, got %d", rec.Code)
	}
	var ent GraphEntity
	_ = json.Unmarshal(rec.Body.Bytes(), &ent)
	if !ent.DegradedFallbackUsed || ent.ProviderStatus != "OWN08_PROVIDER_UNAVAILABLE" {
		t.Fatalf("expected degraded fallback, got %+v", ent)
	}

	// Cross-tenant IDOR check
	reqIDOR := httptest.NewRequest(http.MethodGet, CanonicalRoute+"?id="+ent.ID, nil)
	reqIDOR.Header.Set("Authorization", "Bearer "+tokB)
	recIDOR := httptest.NewRecorder()
	mux.ServeHTTP(recIDOR, reqIDOR)
	if recIDOR.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant isolation, got %d", recIDOR.Code)
	}

	// Rate limit 429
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
