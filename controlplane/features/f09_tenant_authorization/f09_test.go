package f09_tenant_authorization

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"go.etcd.io/bbolt"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
)

func newF09Env(t *testing.T, dbPath string, lim *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
	t.Helper()
	db, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("open bbolt: %v", err)
	}
	guard, err := auth.NewGuard(db, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		_ = db.Close()
		t.Fatalf("new guard: %v", err)
	}
	svc, err := NewService(Config{
		DB:                   db,
		Guard:                guard,
		HMACKey:              []byte("fedcba9876543210fedcba9876543210"),
		Limiter:              lim,
		AllowLoopbackForTest: true,
	})
	if err != nil {
		_ = db.Close()
		t.Fatalf("new service: %v", err)
	}
	mux := http.NewServeMux()
	svc.RegisterRoutes(mux)
	return svc, mux, guard, db
}

func issueF09Token(t *testing.T, g *auth.Guard, tenantID, actor string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{
		TenantID: tenantID,
		ActorID:  actor,
		Roles:    roles,
	}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func TestF09PersistenceIdempotencyAndOptimisticLock(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "f09.db")
	svc, mux, guard, db := newF09Env(t, dbPath, nil)
	tok := issueF09Token(t, guard, "tenant-a", "alice", "admin")

	payload := []byte(`{"name":"primary-f09","mode":"least_privilege","quota_limit":25}`)
	req := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Idempotency-Key", "idem-f09-1")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}
	var created Record
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !svc.VerifySignature(created) {
		t.Fatalf("signature verification failed")
	}

	// Replay with mismatched payload must return 409
	badPayload := []byte(`{"name":"mutated-f09","mode":"least_privilege","quota_limit":50}`)
	req2 := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewReader(badPayload))
	req2.Header.Set("Authorization", "Bearer "+tok)
	req2.Header.Set("Idempotency-Key", "idem-f09-1")
	w2 := httptest.NewRecorder()
	mux.ServeHTTP(w2, req2)
	if w2.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", w2.Code)
	}

	// Reopen DB to verify on-disk ACID persistence
	_ = db.Close()
	_, mux2, guard2, db2 := newF09Env(t, dbPath, nil)
	defer db2.Close()
	tok2 := issueF09Token(t, guard2, "tenant-a", "alice", "admin")

	listReq := httptest.NewRequest(http.MethodGet, AliasRoute, nil)
	listReq.Header.Set("Authorization", "Bearer "+tok2)
	lw := httptest.NewRecorder()
	mux2.ServeHTTP(lw, listReq)
	if lw.Code != http.StatusOK || !bytes.Contains(lw.Body.Bytes(), []byte(created.ID)) {
		t.Fatalf("expected persisted record after reopen, got %d: %s", lw.Code, lw.Body.String())
	}

	// Optimistic lock conflict on stale version
	staleUpd := []byte(`{"name":"updated","mode":"auditor_readonly","quota_limit":30,"version":99}`)
	ureq := httptest.NewRequest(http.MethodPut, CanonicalRoute+"/"+created.ID, bytes.NewReader(staleUpd))
	ureq.Header.Set("Authorization", "Bearer "+tok2)
	uw := httptest.NewRecorder()
	mux2.ServeHTTP(uw, ureq)
	if uw.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale version, got %d", uw.Code)
	}
}

func TestF09TenantIsolationRateLimitAndSoftDelete(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "f09_iso.db")
	_, mux, guard, db := newF09Env(t, dbPath, ratelimit.NewLimiter(0.01, 2))
	defer db.Close()

	tokA := issueF09Token(t, guard, "tenant-a", "alice", "admin")
	tokB := issueF09Token(t, guard, "tenant-b", "bob", "admin")

	payload := []byte(`{"name":"isolated-f09","mode":"least_privilege","quota_limit":10}`)
	req := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+tokA)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", w.Code)
	}
	var rec Record
	_ = json.Unmarshal(w.Body.Bytes(), &rec)

	// Tenant B cannot delete Tenant A's record
	dreq := httptest.NewRequest(http.MethodDelete, CanonicalRoute+"/"+rec.ID, nil)
	dreq.Header.Set("Authorization", "Bearer "+tokB)
	dw := httptest.NewRecorder()
	mux.ServeHTTP(dw, dreq)
	if dw.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant delete, got %d", dw.Code)
	}

	// Tenant A soft-deletes cleanly
	dreqA := httptest.NewRequest(http.MethodDelete, CanonicalRoute+"/"+rec.ID, nil)
	dreqA.Header.Set("Authorization", "Bearer "+tokA)
	dwA := httptest.NewRecorder()
	mux.ServeHTTP(dwA, dreqA)
	if dwA.Code != http.StatusOK {
		t.Fatalf("expected 200 soft delete, got %d", dwA.Code)
	}

	// Exhaust rate limiter on Tenant A
	hit429 := false
	for i := 0; i < 6; i++ {
		r := httptest.NewRequest(http.MethodGet, CanonicalRoute, nil)
		r.Header.Set("Authorization", "Bearer "+tokA)
		rw := httptest.NewRecorder()
		mux.ServeHTTP(rw, r)
		if rw.Code == http.StatusTooManyRequests {
			hit429 = true
			break
		}
	}
	if !hit429 {
		t.Fatalf("expected 429 rate limit")
	}
}
