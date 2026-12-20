// Package f20billing tests R28-F20 (Stripe/Usage Metering & Self-Serve Billing).
// Part of #2 (R28-F20), Refs #18
package f20billing

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"go.etcd.io/bbolt"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/resilienthttp"
)

func openTestDB(t *testing.T) (*bbolt.DB, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "f20_billing.db")
	db, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("open bbolt: %v", err)
	}
	return db, dbPath
}

func newTestService(t *testing.T, db *bbolt.DB, own14URL string, limiter *ratelimit.Limiter) (*Service, *auth.Guard) {
	t.Helper()
	masterKey := []byte("0123456789abcdef0123456789abcdef")
	guard, err := auth.NewGuard(db, masterKey)
	if err != nil {
		t.Fatalf("new guard: %v", err)
	}
	idem, err := idempotency.NewStore(db)
	if err != nil {
		t.Fatalf("new idem: %v", err)
	}
	if limiter == nil {
		limiter = ratelimit.NewLimiter(100, 100)
	}
	client := resilienthttp.NewClient(resilienthttp.Config{
		ProviderCode:         ProviderUnavailable,
		ConnectTimeout:       500 * time.Millisecond,
		RequestTimeout:       500 * time.Millisecond,
		MaxRetries:           1,
		FailureLimit:         2,
		Window:               10 * time.Second,
		BaseBackoff:          10 * time.Millisecond,
		AllowLoopbackForTest: true,
	})
	svc, err := NewService(Config{
		DB:            db,
		MasterKey:     masterKey,
		AuthGuard:     guard,
		IdemStore:     idem,
		Limiter:       limiter,
		HTTPClient:    client,
		StripeSecret:  "whsec_test_secret_f20",
		OWN14Endpoint: own14URL,
	})
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	return svc, guard
}

// --- Tier 1: Unit Tests ---

func TestVerifyStripeSignature(t *testing.T) {
	secret := "whsec_unit_test"
	ts := "1766280000"
	payload := []byte(`{"id":"evt_1","type":"invoice.paid","tenant_id":"t-1","entitlement_id":"ent-1"}`)
	sig := ComputeStripeSignature(secret, ts, payload)

	if !VerifyStripeSignature(secret, ts, payload, sig) {
		t.Fatal("expected valid signature to verify")
	}
	if VerifyStripeSignature("wrong_secret", ts, payload, sig) {
		t.Fatal("expected wrong secret to fail")
	}
	if VerifyStripeSignature(secret, "1766280001", payload, sig) {
		t.Fatal("expected wrong timestamp to fail")
	}
	if VerifyStripeSignature(secret, ts, []byte(`{"tampered":true}`), sig) {
		t.Fatal("expected tampered payload to fail")
	}
	if VerifyStripeSignature("", ts, payload, sig) {
		t.Fatal("expected empty secret to fail")
	}
}

func TestWindowedUsageAggregation(t *testing.T) {
	db, _ := openTestDB(t)
	defer db.Close()
	svc, _ := newTestService(t, db, "", nil)

	ctx := context.Background()
	ent, err := svc.CreateEntitlement(ctx, "tenant-agg", CreateEntitlementRequest{
		EntitlementID: "ent-agg-1",
		PlanTier:      "pro",
	})
	if err != nil {
		t.Fatalf("create entitlement: %v", err)
	}

	base := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	entries := []RecordUsageRequest{
		{EntitlementID: ent.EntitlementID, MetricName: "bandwidth_gb", Quantity: 12.5, WindowStart: base, WindowEnd: base.Add(time.Hour)},
		{EntitlementID: ent.EntitlementID, MetricName: "bandwidth_gb", Quantity: 7.5, WindowStart: base.Add(30 * time.Minute), WindowEnd: base.Add(90 * time.Minute)},
		{EntitlementID: ent.EntitlementID, MetricName: "seat_count", Quantity: 8, WindowStart: base, WindowEnd: base.Add(time.Hour)},
		// Outside the queried window:
		{EntitlementID: ent.EntitlementID, MetricName: "bandwidth_gb", Quantity: 100, WindowStart: base.Add(24 * time.Hour), WindowEnd: base.Add(25 * time.Hour)},
	}
	for _, r := range entries {
		if _, err := svc.RecordUsage(ctx, "tenant-agg", r); err != nil {
			t.Fatalf("record usage: %v", err)
		}
	}

	agg, err := svc.AggregateUsage("tenant-agg", ent.EntitlementID, base, base.Add(2*time.Hour))
	if err != nil {
		t.Fatalf("aggregate usage: %v", err)
	}
	if agg.EntryCount != 3 {
		t.Fatalf("expected 3 entries in window, got %d", agg.EntryCount)
	}
	if agg.TotalBandwidthGB != 20.0 {
		t.Fatalf("expected 20.0 bandwidth_gb, got %v", agg.TotalBandwidthGB)
	}
	if agg.TotalSeats != 8.0 {
		t.Fatalf("expected 8.0 seat_count, got %v", agg.TotalSeats)
	}
}

// --- Tier 2: Integration Tests ---

func TestBboltReopenAndLedgerIntegrity(t *testing.T) {
	db, dbPath := openTestDB(t)
	svc, _ := newTestService(t, db, "", nil)
	ctx := context.Background()

	ent, err := svc.CreateEntitlement(ctx, "tenant-persist", CreateEntitlementRequest{
		EntitlementID:    "ent-p1",
		PlanTier:         "enterprise",
		StripeCustomerID: "cus_123",
	})
	if err != nil {
		t.Fatalf("create entitlement: %v", err)
	}

	now := time.Now().UTC()
	if _, err := svc.RecordUsage(ctx, "tenant-persist", RecordUsageRequest{
		EntitlementID: ent.EntitlementID,
		MetricName:    "bandwidth_gb",
		Quantity:      42.0,
		WindowStart:   now.Add(-time.Hour),
		WindowEnd:     now,
	}); err != nil {
		t.Fatalf("record usage: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close db: %v", err)
	}

	reopened, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("reopen bbolt: %v", err)
	}
	defer reopened.Close()

	svc2, _ := newTestService(t, reopened, "", nil)
	got, err := svc2.GetEntitlement(ctx, "tenant-persist", "ent-p1")
	if err != nil {
		t.Fatalf("get entitlement after reopen: %v", err)
	}
	if got.UsedBandwidthGB != 42.0 || got.StripeCustomerID != "cus_123" {
		t.Fatalf("unexpected persisted entitlement: %+v", got)
	}
	count, err := svc2.VerifyLedgerIntegrity()
	if err != nil || count != 1 {
		t.Fatalf("expected 1 valid ledger entry, got count=%d err=%v", count, err)
	}
}

func TestOptimisticLockAndSoftDeleteNonResurrection(t *testing.T) {
	db, _ := openTestDB(t)
	defer db.Close()
	svc, _ := newTestService(t, db, "", nil)
	ctx := context.Background()

	ent, err := svc.CreateEntitlement(ctx, "tenant-lock", CreateEntitlementRequest{
		EntitlementID: "ent-lock-1",
		PlanTier:      "free",
	})
	if err != nil {
		t.Fatalf("create entitlement: %v", err)
	}

	// Update with stale version -> ErrConflict
	if _, err := svc.UpdateEntitlement(ctx, "tenant-lock", ent.EntitlementID, UpdateEntitlementRequest{
		PlanTier: "pro",
		Version:  ent.Version + 5,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict, got %v", err)
	}

	// Valid update bumps version
	updated, err := svc.UpdateEntitlement(ctx, "tenant-lock", ent.EntitlementID, UpdateEntitlementRequest{
		PlanTier: "pro",
		Version:  ent.Version,
	})
	if err != nil || updated.Version != 2 {
		t.Fatalf("expected version 2, got %+v err=%v", updated, err)
	}

	// Soft-delete
	deleted, err := svc.DeleteEntitlement(ctx, "tenant-lock", ent.EntitlementID, updated.Version)
	if err != nil || deleted.DeletedAt == nil {
		t.Fatalf("expected soft delete, got %+v err=%v", deleted, err)
	}

	// Non-resurrection on update and re-create
	if _, err := svc.UpdateEntitlement(ctx, "tenant-lock", ent.EntitlementID, UpdateEntitlementRequest{
		Status:  "active",
		Version: deleted.Version,
	}); !errors.Is(err, ErrDeleted) {
		t.Fatalf("expected ErrDeleted on update, got %v", err)
	}
	if _, err := svc.CreateEntitlement(ctx, "tenant-lock", CreateEntitlementRequest{
		EntitlementID: ent.EntitlementID,
		PlanTier:      "pro",
	}); !errors.Is(err, ErrDeleted) {
		t.Fatalf("expected ErrDeleted on re-create, got %v", err)
	}
}

func TestOWN14DegradedSync(t *testing.T) {
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failing.Close()

	db, _ := openTestDB(t)
	defer db.Close()
	svc, _ := newTestService(t, db, failing.URL, nil)

	res, err := svc.SyncOWN14(context.Background(), "tenant-sync")
	if err != nil {
		t.Fatalf("expected graceful degradation without error, got %v", err)
	}
	if !res.Degraded || res.ErrorCode != ProviderUnavailable {
		t.Fatalf("expected degraded %s, got %+v", ProviderUnavailable, res)
	}

	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer healthy.Close()

	svcOK, _ := newTestService(t, db, healthy.URL, nil)
	resOK, err := svcOK.SyncOWN14(context.Background(), "tenant-sync")
	if err != nil || resOK.Degraded || resOK.Status != "synced" {
		t.Fatalf("expected healthy sync, got %+v err=%v", resOK, err)
	}
}

// --- Tier 3: HTTP Contract Tests ---

func TestHTTPContractAndTenantIsolation(t *testing.T) {
	db, _ := openTestDB(t)
	defer db.Close()
	svc, guard := newTestService(t, db, "", nil)

	mux := http.NewServeMux()
	svc.RegisterRoutes(mux)

	tokenA, err := guard.IssueSessionToken(auth.Principal{
		ActorID:  "user-a",
		TenantID: "tenant-a",
		Roles:    []string{"admin"},
	}, time.Hour)
	if err != nil {
		t.Fatalf("issue tokenA: %v", err)
	}
	tokenB, err := guard.IssueSessionToken(auth.Principal{
		ActorID:  "user-b",
		TenantID: "tenant-b",
		Roles:    []string{"admin"},
	}, time.Hour)
	if err != nil {
		t.Fatalf("issue tokenB: %v", err)
	}

	// 401 missing auth
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/entitlements", nil)
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 missing auth, got %d", rec.Code)
	}

	// 401 spoofed x-tenant-id header
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, CanonicalRoute+"/entitlements", nil)
	req.Header.Set("Authorization", "Bearer "+tokenA)
	req.Header.Set("x-tenant-id", "tenant-b")
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 spoofed header, got %d", rec.Code)
	}

	// 400 invalid JSON
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, CanonicalRoute+"/entitlements", bytes.NewBufferString(`{bad json`))
	req.Header.Set("Authorization", "Bearer "+tokenA)
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid JSON, got %d", rec.Code)
	}

	// 201 create with Idempotency-Key
	createBody := []byte(`{"entitlement_id":"ent-http-1","plan_tier":"pro"}`)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, CanonicalRoute+"/entitlements", bytes.NewReader(createBody))
	req.Header.Set("Authorization", "Bearer "+tokenA)
	req.Header.Set("Idempotency-Key", "idem-f20-1")
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 create, got %d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", rec.Header().Get("Cache-Control"))
	}

	// 409 idempotency conflict (same key, different payload)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, CanonicalRoute+"/entitlements", bytes.NewBufferString(`{"entitlement_id":"ent-http-2","plan_tier":"free"}`))
	req.Header.Set("Authorization", "Bearer "+tokenA)
	req.Header.Set("Idempotency-Key", "idem-f20-1")
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 idempotency conflict, got %d", rec.Code)
	}

	// 200 cached entitlement check (<10ms) via AliasRoute
	start := time.Now()
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, AliasRoute+"/entitlements/ent-http-1", nil)
	req.Header.Set("Authorization", "Bearer "+tokenA)
	mux.ServeHTTP(rec, req)
	elapsed := time.Since(start)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 get entitlement, got %d", rec.Code)
	}
	if elapsed >= 10*time.Millisecond {
		t.Fatalf("expected <10ms entitlement check, took %v", elapsed)
	}

	// Tenant isolation: tenant B cannot read tenant A's entitlement
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, CanonicalRoute+"/entitlements/ent-http-1", nil)
	req.Header.Set("Authorization", "Bearer "+tokenB)
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant isolation, got %d", rec.Code)
	}

	// Stripe webhook HMAC verification (401 invalid, 200 valid)
	webhookPayload, _ := json.Marshal(StripeWebhookEvent{
		ID:            "evt_http_1",
		Type:          "customer.subscription.updated",
		TenantID:      "tenant-a",
		EntitlementID: "ent-http-1",
		PlanTier:      "enterprise",
	})
	ts := "1766281234"
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, CanonicalRoute+"/webhook/stripe", bytes.NewReader(webhookPayload))
	req.Header.Set("X-Stripe-Timestamp", ts)
	req.Header.Set("X-Stripe-Signature", "deadbeef")
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 bad stripe sig, got %d", rec.Code)
	}

	validSig := ComputeStripeSignature("whsec_test_secret_f20", ts, webhookPayload)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, CanonicalRoute+"/webhook/stripe", bytes.NewReader(webhookPayload))
	req.Header.Set("X-Stripe-Timestamp", ts)
	req.Header.Set("X-Stripe-Signature", validSig)
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 valid stripe webhook, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 429 rate limiting check
	rlSvc, rlGuard := newTestService(t, db, "", ratelimit.NewLimiter(1, 1))
	rlMux := http.NewServeMux()
	rlSvc.RegisterRoutes(rlMux)
	rlToken, _ := rlGuard.IssueSessionToken(auth.Principal{
		ActorID:  "user-rl",
		TenantID: "tenant-rl",
		Roles:    []string{"viewer"},
	}, time.Hour)
	hit429 := false
	for i := 0; i < 5; i++ {
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, CanonicalRoute+"/entitlements", nil)
		req.Header.Set("Authorization", "Bearer "+rlToken)
		rlMux.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			hit429 = true
			break
		}
	}
	if !hit429 {
		t.Fatal("expected at least one 429 rate limited response")
	}
}
