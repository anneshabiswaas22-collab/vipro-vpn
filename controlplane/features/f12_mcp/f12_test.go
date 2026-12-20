package f12mcp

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

func setupF12Env(t *testing.T, upstreamURL string, burst int) (*http.ServeMux, *auth.Guard, *Service, *Repository, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "f12.db")
	db, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("bolt.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	secret := []byte("0123456789abcdef0123456789abcdef-f12-secret")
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
	client := resilienthttp.NewClient(resilienthttp.Config{
		ProviderCode:         ProviderCode,
		MaxRetries:           1,
		FailureLimit:         2,
		BaseBackoff:          2 * time.Millisecond,
		AllowLoopbackForTest: true,
	})
	svc, err := NewService(repo, secret, client, upstreamURL)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	h := NewHandler(svc, repo, guard, idem, ratelimit.NewLimiter(10, burst))
	mux := http.NewServeMux()
	h.Register(mux)
	return mux, guard, svc, repo, dbPath
}

// Tier 1: Unit tests (schema validation, capability token HMAC, HITL transitions).
func TestF12UnitSchemaValidationAndCapabilityToken(t *testing.T) {
	_, _, svc, _, _ := setupF12Env(t, "", 20)

	if _, err := svc.ValidateParams("vpn.unknown.tool", nil); err != ErrUnknownTool {
		t.Fatalf("expected ErrUnknownTool, got %v", err)
	}
	if _, err := svc.ValidateParams("vpn.policy.inspect", map[string]any{"profile_id": "p1", "injected": true}); err == nil {
		t.Fatal("expected strict schema rejection for unknown parameter key")
	}
	if _, err := svc.ValidateParams("vpn.policy.inspect", map[string]any{"profile_id": ""}); err == nil {
		t.Fatal("expected rejection for empty required string")
	}
	schema, err := svc.ValidateParams("vpn.tunnel.rotate_keys", map[string]any{"node_id": "n1", "reason": "rotation", "grace_seconds": 30})
	if err != nil || !schema.RequiresApproval {
		t.Fatalf("expected valid approval-required schema, got err=%v req=%v", err, schema.RequiresApproval)
	}
	tok, err := svc.IssueCapabilityToken("tenant-a", "vpn.tunnel.rotate_keys")
	if err != nil || len(tok) != 64 {
		t.Fatalf("expected 64-hex HMAC capability token, got len=%d err=%v", len(tok), err)
	}
}

// Tier 2: Integration tests (real bbolt persistence, auth 401/403, IDOR, idempotency 409, optimistic lock 409, rate limit 429, degraded fallback).
func TestF12IntegrationFullLifecycleAndSecurityInvariants(t *testing.T) {
	// Failing upstream server triggers [SES-2] degraded fallback deterministically.
	failingUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failingUpstream.Close()

	mux, guard, svc, _, _ := setupF12Env(t, failingUpstream.URL, 10)

	adminTok, _ := guard.IssueSessionToken(auth.Principal{TenantID: "tenant-a", ActorID: "admin-a", Roles: []string{"admin"}}, time.Hour)
	viewerTok, _ := guard.IssueSessionToken(auth.Principal{TenantID: "tenant-a", ActorID: "viewer-a", Roles: []string{"viewer"}}, time.Hour)
	otherTenantTok, _ := guard.IssueSessionToken(auth.Principal{TenantID: "tenant-b", ActorID: "admin-b", Roles: []string{"admin"}}, time.Hour)

	// 401 unauthenticated
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, CanonicalRoute, nil))
	if rr.Code != http.StatusUnauthorized || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 401+no-store, got %d %q", rr.Code, rr.Header().Get("Cache-Control"))
	}

	// 403 cross-tenant query mismatch (IDOR)
	reqIDOR := httptest.NewRequest(http.MethodGet, CanonicalRoute+"?tenant_id=tenant-b", nil)
	reqIDOR.Header.Set("Authorization", "Bearer "+adminTok)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, reqIDOR)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 IDOR, got %d", rr.Code)
	}

	// 403 viewer attempting POST
	reqViewer := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(`{}`))
	reqViewer.Header.Set("Authorization", "Bearer "+viewerTok)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, reqViewer)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 viewer role, got %d", rr.Code)
	}

	// 201 create pending_approval invocation with valid capability token + Idempotency-Key + degraded fallback
	capTok, _ := svc.IssueCapabilityToken("tenant-a", "vpn.tunnel.rotate_keys")
	bodyA := `{"invocation_id":"inv-01","tool_name":"vpn.tunnel.rotate_keys","capability_token":"` + capTok + `","params":{"node_id":"edge-1","reason":"monthly"}}`
	reqCreate := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(bodyA))
	reqCreate.Header.Set("Authorization", "Bearer "+adminTok)
	reqCreate.Header.Set("Idempotency-Key", "idem-f12-1")
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, reqCreate)
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rr.Code, rr.Body.String())
	}
	var created struct {
		Invocation Invocation `json:"invocation"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created: %v", err)
	}
	if created.Invocation.ApprovalState != StatePendingApproval || !created.Invocation.Degraded {
		t.Fatalf("expected pending_approval+degraded, got %+v", created.Invocation)
	}

	// Replay with same Idempotency-Key + different payload -> 409 Conflict
	bodyConflict := `{"invocation_id":"inv-02","tool_name":"vpn.tunnel.rotate_keys","capability_token":"` + capTok + `","params":{"node_id":"edge-2","reason":"changed"}}`
	reqConflict := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(bodyConflict))
	reqConflict.Header.Set("Authorization", "Bearer "+adminTok)
	reqConflict.Header.Set("Idempotency-Key", "idem-f12-1")
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, reqConflict)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 idempotency conflict, got %d", rr.Code)
	}

	// Optimistic lock mismatch on PATCH -> 409 Conflict
	reqBadVer := httptest.NewRequest(http.MethodPatch, AliasRoute, bytes.NewBufferString(`{"invocation_id":"inv-01","version":99,"approve":true}`))
	reqBadVer.Header.Set("Authorization", "Bearer "+adminTok)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, reqBadVer)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 version conflict, got %d", rr.Code)
	}

	// Valid PATCH approval -> 200 OK
	reqApprove := httptest.NewRequest(http.MethodPatch, AliasRoute, bytes.NewBufferString(`{"invocation_id":"inv-01","version":1,"approve":true}`))
	reqApprove.Header.Set("Authorization", "Bearer "+adminTok)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, reqApprove)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 approve, got %d: %s", rr.Code, rr.Body.String())
	}

	// Tenant-B list must see 0 items (strict tenant isolation)
	reqOtherList := httptest.NewRequest(http.MethodGet, CanonicalRoute, nil)
	reqOtherList.Header.Set("Authorization", "Bearer "+otherTenantTok)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, reqOtherList)
	var listOther struct {
		Items []Invocation `json:"items"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &listOther)
	if len(listOther.Items) != 0 {
		t.Fatalf("tenant-b saw tenant-a data: %d items", len(listOther.Items))
	}

	// Soft-delete + non-resurrection check -> 409
	reqDel := httptest.NewRequest(http.MethodDelete, CanonicalRoute+"?invocation_id=inv-01", nil)
	reqDel.Header.Set("Authorization", "Bearer "+adminTok)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, reqDel)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 soft-delete, got %d", rr.Code)
	}

	reqResurrect := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(bodyA))
	reqResurrect.Header.Set("Authorization", "Bearer "+adminTok)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, reqResurrect)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 non-resurrection, got %d", rr.Code)
	}
}

// Tier 3: Rate limit 429 + UI contract JSON shape verification.
func TestF12RateLimitAndUIContractShape(t *testing.T) {
	mux, guard, _, _, _ := setupF12Env(t, "", 1)
	tok, _ := guard.IssueSessionToken(auth.Principal{TenantID: "tenant-rl", ActorID: "u1", Roles: []string{"viewer"}}, time.Hour)

	req1 := httptest.NewRequest(http.MethodGet, CanonicalRoute, nil)
	req1.Header.Set("Authorization", "Bearer "+tok)
	rr1 := httptest.NewRecorder()
	mux.ServeHTTP(rr1, req1)
	if rr1.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr1.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(rr1.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid UI JSON contract: %v", err)
	}
	if payload["feature_id"] != "R28-F12" || payload["event_type"] != CloudEventType {
		t.Fatalf("unexpected UI contract fields: %+v", payload)
	}

	req2 := httptest.NewRequest(http.MethodGet, CanonicalRoute, nil)
	req2.Header.Set("Authorization", "Bearer "+tok)
	rr2 := httptest.NewRecorder()
	mux.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on burst exceed, got %d", rr2.Code)
	}
}
