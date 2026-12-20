package f33_i18n_compliance

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	bolt "go.etcd.io/bbolt"
)

var testSignKey = []byte("f33-signing-key-at-least-32-bytes!!")

func setupF33(t *testing.T, cdnURL string, rate float64, burst int) (*auth.Guard, *http.ServeMux) {
	t.Helper()
	db, err := bolt.Open(filepath.Join(t.TempDir(), "f33.db"), 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("open bbolt: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	guard, err := auth.NewGuard(db, []byte("f33-test-auth-secret-32-bytes-key!"))
	if err != nil {
		t.Fatalf("new guard: %v", err)
	}
	svc, err := NewService(Config{
		DB: db, Guard: guard, SigningKey: testSignKey, CDNEndpoint: cdnURL, AllowLoopback: true, RateLimitPerSec: rate, RateLimitBurst: burst,
	})
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	mux := http.NewServeMux()
	svc.RegisterRoutes(mux)
	return guard, mux
}

func TestF33AuthFailClosedAndRBAC(t *testing.T) {
	guard, mux := setupF33(t, "", 25, 50)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, CanonicalRoute, nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	tok, _ := guard.IssueSessionToken(auth.Principal{TenantID: "t1", ActorID: "a1", Roles: []string{"translator"}}, time.Hour)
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
		t.Fatalf("expected 403 for guest, got %d", recForbid.Code)
	}
}

func TestF33RTLComplianceCRUDIdempotencyOptimisticLockAndSoftDelete(t *testing.T) {
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer cdn.Close()

	guard, mux := setupF33(t, cdn.URL, 50, 100)
	tok, _ := guard.IssueSessionToken(auth.Principal{TenantID: "t-i18n", ActorID: "tr-1", Roles: []string{"translator"}}, time.Hour)

	body := `{"locale":"ar-SA","compliance_pack":"GDPR","messages":{"connect":"اتصل","disconnect":"قطع الاتصال"}}`
	req := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Idempotency-Key", "idem-f33-1")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 + no-store, got %d: %s", rec.Code, rec.Body.String())
	}
	var b I18nBundle
	_ = json.Unmarshal(rec.Body.Bytes(), &b)
	if b.TextDirection != "rtl" || b.GzipSizeBytes <= 0 || b.DegradedFallbackUsed {
		t.Fatalf("expected RTL gzipped non-degraded bundle, got %+v", b)
	}
	if !crypto.VerifyHMACSHA256(testSignKey, []byte(b.AuditChecksum), b.HMACSigHex) {
		t.Fatalf("HMAC signature verification failed")
	}

	// Replay & 409 conflict
	reqRep := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(body))
	reqRep.Header.Set("Authorization", "Bearer "+tok)
	reqRep.Header.Set("Idempotency-Key", "idem-f33-1")
	recRep := httptest.NewRecorder()
	mux.ServeHTTP(recRep, reqRep)
	if recRep.Code != http.StatusCreated || recRep.Header().Get("X-Idempotent-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", recRep.Code)
	}
	reqConf := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(`{"locale":"hi-IN","compliance_pack":"DPDP","messages":{"connect":"जोड़ें"}}`))
	reqConf.Header.Set("Authorization", "Bearer "+tok)
	reqConf.Header.Set("Idempotency-Key", "idem-f33-1")
	recConf := httptest.NewRecorder()
	mux.ServeHTTP(recConf, reqConf)
	if recConf.Code != http.StatusConflict {
		t.Fatalf("expected 409 idempotency conflict, got %d", recConf.Code)
	}

	// Patch & stale version 409
	patch := `{"id":"` + b.ID + `","version":1,"compliance_pack":"DPDP"}`
	reqP := httptest.NewRequest(http.MethodPatch, AliasRoute, bytes.NewBufferString(patch))
	reqP.Header.Set("Authorization", "Bearer "+tok)
	recP := httptest.NewRecorder()
	mux.ServeHTTP(recP, reqP)
	if recP.Code != http.StatusOK {
		t.Fatalf("expected 200 patch, got %d", recP.Code)
	}
	reqStale := httptest.NewRequest(http.MethodPatch, AliasRoute, bytes.NewBufferString(patch))
	reqStale.Header.Set("Authorization", "Bearer "+tok)
	recStale := httptest.NewRecorder()
	mux.ServeHTTP(recStale, reqStale)
	if recStale.Code != http.StatusConflict {
		t.Fatalf("expected 409 stale version, got %d", recStale.Code)
	}

	// Soft-delete -> 200, then GET -> 404
	reqDel := httptest.NewRequest(http.MethodDelete, CanonicalRoute+"?id="+b.ID, nil)
	reqDel.Header.Set("Authorization", "Bearer "+tok)
	recDel := httptest.NewRecorder()
	mux.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusOK {
		t.Fatalf("expected 200 delete, got %d", recDel.Code)
	}
	reqGet := httptest.NewRequest(http.MethodGet, CanonicalRoute+"?id="+b.ID, nil)
	reqGet.Header.Set("Authorization", "Bearer "+tok)
	recGet := httptest.NewRecorder()
	mux.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", recGet.Code)
	}
}

func TestF33TenantIsolationRateLimitAndDegradedFallback(t *testing.T) {
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer failing.Close()

	guard, mux := setupF33(t, failing.URL, 1, 2)
	tokA, _ := guard.IssueSessionToken(auth.Principal{TenantID: "tA", ActorID: "a1", Roles: []string{"admin"}}, time.Hour)
	tokB, _ := guard.IssueSessionToken(auth.Principal{TenantID: "tB", ActorID: "b1", Roles: []string{"admin"}}, time.Hour)

	req := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(`{"locale":"hi-IN","compliance_pack":"DPDP","messages":{"hello":"नमस्ते"}}`))
	req.Header.Set("Authorization", "Bearer "+tokA)
	req.Header.Set("Idempotency-Key", "idem-ta-f33")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 degraded, got %d", rec.Code)
	}
	var b I18nBundle
	_ = json.Unmarshal(rec.Body.Bytes(), &b)
	if !b.DegradedFallbackUsed || b.ProviderStatus != "CORE33_PROVIDER_UNAVAILABLE" {
		t.Fatalf("expected degraded fallback, got %+v", b)
	}

	reqIDOR := httptest.NewRequest(http.MethodGet, CanonicalRoute+"?id="+b.ID, nil)
	reqIDOR.Header.Set("Authorization", "Bearer "+tokB)
	recIDOR := httptest.NewRecorder()
	mux.ServeHTTP(recIDOR, reqIDOR)
	if recIDOR.Code != http.StatusNotFound {
		t.Fatalf("expected 404 IDOR isolation, got %d", recIDOR.Code)
	}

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
