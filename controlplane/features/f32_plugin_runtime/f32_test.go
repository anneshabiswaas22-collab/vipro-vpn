package f32_plugin_runtime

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

func setupF32(t *testing.T, regURL string, rate float64, burst int) (*auth.Guard, *http.ServeMux) {
	t.Helper()
	db, err := bolt.Open(filepath.Join(t.TempDir(), "f32.db"), 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("open bbolt: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	guard, err := auth.NewGuard(db, []byte("f32-test-auth-secret-32-bytes-key!"))
	if err != nil {
		t.Fatalf("new guard: %v", err)
	}
	svc, err := NewService(Config{
		DB: db, Guard: guard, RegistryURL: regURL, AllowLoopback: true, RateLimitPerSec: rate, RateLimitBurst: burst,
	})
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	mux := http.NewServeMux()
	svc.RegisterRoutes(mux)
	return guard, mux
}

func TestF32AuthFailClosedAndCapabilityGuard(t *testing.T) {
	guard, mux := setupF32(t, "", 25, 50)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, CanonicalRoute, nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	tok, _ := guard.IssueSessionToken(auth.Principal{TenantID: "t1", ActorID: "a1", Roles: []string{"admin"}}, time.Hour)
	reqSpoof := httptest.NewRequest(http.MethodGet, CanonicalRoute, nil)
	reqSpoof.Header.Set("Authorization", "Bearer "+tok)
	reqSpoof.Header.Set("X-Tenant-Id", "t2")
	recSpoof := httptest.NewRecorder()
	mux.ServeHTTP(recSpoof, reqSpoof)
	if recSpoof.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed header, got %d", recSpoof.Code)
	}

	tokViewer, _ := guard.IssueSessionToken(auth.Principal{TenantID: "t1", ActorID: "v1", Roles: []string{"viewer"}}, time.Hour)
	reqForbid := httptest.NewRequest(http.MethodGet, AliasRoute, nil)
	reqForbid.Header.Set("Authorization", "Bearer "+tokViewer)
	recForbid := httptest.NewRecorder()
	mux.ServeHTTP(recForbid, reqForbid)
	if recForbid.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer, got %d", recForbid.Code)
	}

	// Disallowed capability -> 400
	reqBadCap := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(`{"plugin_slug":"evil","plugin_version":"1.0.0","capabilities":["sys:root_exec"]}`))
	reqBadCap.Header.Set("Authorization", "Bearer "+tok)
	reqBadCap.Header.Set("Idempotency-Key", "idem-bad-cap")
	recBadCap := httptest.NewRecorder()
	mux.ServeHTTP(recBadCap, reqBadCap)
	if recBadCap.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for disallowed capability, got %d", recBadCap.Code)
	}
}

func TestF32CRUDIdempotencyOptimisticLockAndSoftDelete(t *testing.T) {
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer reg.Close()

	guard, mux := setupF32(t, reg.URL, 50, 100)
	tok, _ := guard.IssueSessionToken(auth.Principal{TenantID: "t-plug", ActorID: "op-1", Roles: []string{"operator"}}, time.Hour)

	body := `{"plugin_slug":"dns-guard-hook","plugin_version":"1.2.0","capabilities":["hook:dns_filter","hook:telemetry"],"cpu_quota_ms":12,"ram_quota_mb":64}`
	req := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Idempotency-Key", "idem-f32-1")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 + no-store, got %d: %s", rec.Code, rec.Body.String())
	}
	var ext InstalledExtension
	_ = json.Unmarshal(rec.Body.Bytes(), &ext)
	if !ext.SignatureVerified || ext.DegradedFallbackUsed {
		t.Fatalf("expected verified non-degraded extension, got %+v", ext)
	}

	// Replay -> 201 + X-Idempotent-Replay
	reqRep := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(body))
	reqRep.Header.Set("Authorization", "Bearer "+tok)
	reqRep.Header.Set("Idempotency-Key", "idem-f32-1")
	recRep := httptest.NewRecorder()
	mux.ServeHTTP(recRep, reqRep)
	if recRep.Code != http.StatusCreated || recRep.Header().Get("X-Idempotent-Replay") != "true" {
		t.Fatalf("expected replay 201, got %d", recRep.Code)
	}

	// Conflict -> 409
	reqConf := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(`{"plugin_slug":"other","plugin_version":"2.0.0","capabilities":["hook:telemetry"]}`))
	reqConf.Header.Set("Authorization", "Bearer "+tok)
	reqConf.Header.Set("Idempotency-Key", "idem-f32-1")
	recConf := httptest.NewRecorder()
	mux.ServeHTTP(recConf, reqConf)
	if recConf.Code != http.StatusConflict {
		t.Fatalf("expected 409 idempotency conflict, got %d", recConf.Code)
	}

	// Patch version 1 -> 2, then stale -> 409
	patch := `{"id":"` + ext.ID + `","version":1,"lifecycle_status":"enabled"}`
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
	reqDel := httptest.NewRequest(http.MethodDelete, CanonicalRoute+"?id="+ext.ID, nil)
	reqDel.Header.Set("Authorization", "Bearer "+tok)
	recDel := httptest.NewRecorder()
	mux.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusOK {
		t.Fatalf("expected 200 delete, got %d", recDel.Code)
	}
	reqGet := httptest.NewRequest(http.MethodGet, CanonicalRoute+"?id="+ext.ID, nil)
	reqGet.Header.Set("Authorization", "Bearer "+tok)
	recGet := httptest.NewRecorder()
	mux.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", recGet.Code)
	}
}

func TestF32TenantIsolationRateLimitAndDegradedFallback(t *testing.T) {
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failing.Close()

	guard, mux := setupF32(t, failing.URL, 1, 2)
	tokA, _ := guard.IssueSessionToken(auth.Principal{TenantID: "tA", ActorID: "a1", Roles: []string{"admin"}}, time.Hour)
	tokB, _ := guard.IssueSessionToken(auth.Principal{TenantID: "tB", ActorID: "b1", Roles: []string{"admin"}}, time.Hour)

	req := httptest.NewRequest(http.MethodPost, CanonicalRoute, bytes.NewBufferString(`{"plugin_slug":"local-hook","plugin_version":"1.0.0","capabilities":["hook:pre_connect"]}`))
	req.Header.Set("Authorization", "Bearer "+tokA)
	req.Header.Set("Idempotency-Key", "idem-ta-f32")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 degraded, got %d", rec.Code)
	}
	var ext InstalledExtension
	_ = json.Unmarshal(rec.Body.Bytes(), &ext)
	if !ext.DegradedFallbackUsed || ext.ProviderStatus != "CORE32_PROVIDER_UNAVAILABLE" {
		t.Fatalf("expected degraded fallback, got %+v", ext)
	}

	reqIDOR := httptest.NewRequest(http.MethodGet, CanonicalRoute+"?id="+ext.ID, nil)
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
