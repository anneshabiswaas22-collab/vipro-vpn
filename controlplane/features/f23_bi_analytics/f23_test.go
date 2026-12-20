package f23bi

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

func newF23TestEnv(t *testing.T, rate float64, burst int) (*bolt.DB, *Repository, *RS256Signer, *auth.Guard, *http.ServeMux, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "f23.db")
	db, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("open bolt: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	secret := []byte("f23-bi-master-secret-0123456789a")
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
	signer, err := NewRS256Signer()
	if err != nil {
		t.Fatalf("new signer: %v", err)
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
	svc := NewService(repo, signer, client)
	h := NewHandler(svc, guard, idem, ratelimit.NewLimiter(rate, burst))
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	return db, repo, signer, guard, mux, dbPath
}

func issueF23Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles []string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func TestUnitRS256EmbedJWTMintVerifyAndTamperRejection(t *testing.T) {
	signer, err := NewRS256Signer()
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	tok, claims, err := signer.Mint("tenant-a", "exec-1", "dash-bandwidth", 300)
	if err != nil || claims.TenantID != "tenant-a" {
		t.Fatalf("mint failed: %v", err)
	}
	verified, err := signer.Verify(tok)
	if err != nil || verified.DashboardID != "dash-bandwidth" {
		t.Fatalf("verify failed: %+v err=%v", verified, err)
	}
	// Tampering with token must fail verification
	if _, err := signer.Verify(tok + "tampered"); err != ErrInvalidJWT {
		t.Fatalf("expected ErrInvalidJWT on tampered token, got %v", err)
	}
}

func TestIntegrationPersistenceOptimisticLockAndSoftDelete(t *testing.T) {
	db, repo, _, _, _, dbPath := newF23TestEnv(t, 100, 100)

	s, err := repo.UpsertSchedule("tenant-a", UpsertScheduleRequest{
		ScheduleID:       "sch-1",
		DashboardID:      "exec-kpi",
		Name:             "Weekly Bandwidth Executive Summary",
		CronExpr:         "0 8 * * 1",
		RecipientChannel: "email:ops@example.com",
	})
	if err != nil || s.Version != 1 {
		t.Fatalf("upsert schedule: %+v err=%v", s, err)
	}
	_, err = repo.UpsertSchedule("tenant-a", UpsertScheduleRequest{
		ScheduleID:      "sch-1",
		DashboardID:     "exec-kpi",
		CronExpr:        "0 9 * * 1",
		ExpectedVersion: 99,
	})
	if err != ErrVersionConflict {
		t.Fatalf("expected ErrVersionConflict, got %v", err)
	}
	if err := repo.SoftDeleteSchedule("tenant-a", "sch-1"); err != nil {
		t.Fatalf("soft delete: %v", err)
	}
	_, err = repo.UpsertSchedule("tenant-a", UpsertScheduleRequest{
		ScheduleID:  "sch-1",
		DashboardID: "exec-kpi",
		CronExpr:    "0 9 * * 1",
	})
	if err != ErrDeletedRecord {
		t.Fatalf("expected ErrDeletedRecord, got %v", err)
	}

	_, _ = repo.UpsertSchedule("tenant-a", UpsertScheduleRequest{
		ScheduleID:  "sch-2",
		DashboardID: "exec-sla",
		Name:        "Daily SLA",
		CronExpr:    "0 7 * * *",
	})
	_ = db.Close()

	db2, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer db2.Close()
	repo2, err := NewRepository(db2, []byte("f23-bi-master-secret-0123456789a"))
	if err != nil {
		t.Fatalf("repo2: %v", err)
	}
	list, err := repo2.ListSchedules("tenant-a")
	if err != nil || len(list) != 1 || list[0].ScheduleID != "sch-2" {
		t.Fatalf("expected only sch-2 after reopen, got %+v err=%v", list, err)
	}
}

func TestHTTPContractAuthTenantIsolationDegradedOWN15AndRateLimit(t *testing.T) {
	_, _, _, guard, mux, _ := newF23TestEnv(t, 100, 100)
	tokA := issueF23Token(t, guard, "tenant-a", "op-a", []string{"operator"})
	tokB := issueF23Token(t, guard, "tenant-b", "vw-b", []string{"viewer"})

	// 1. Missing auth -> 401
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, CanonicalRoute+"/schedules", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}

	// 2. Spoofed x-tenant-id -> 401
	rSpoof := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/schedules", nil)
	rSpoof.Header.Set("Authorization", "Bearer "+tokA)
	rSpoof.Header.Set("x-tenant-id", "tenant-b")
	wSpoof := httptest.NewRecorder()
	mux.ServeHTTP(wSpoof, rSpoof)
	if wSpoof.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed header, got %d", wSpoof.Code)
	}

	// 3. Create schedule with Idempotency-Key -> 201 + no-store
	body := `{"schedule_id":"s1","dashboard_id":"d1","name":"Exec","cron_expr":"0 8 * * 1","recipient_channel":"slack"}`
	rC := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/schedules", bytes.NewBufferString(body))
	rC.Header.Set("Authorization", "Bearer "+tokA)
	rC.Header.Set("Idempotency-Key", "idem-f23-1")
	wC := httptest.NewRecorder()
	mux.ServeHTTP(wC, rC)
	if wC.Code != http.StatusCreated || wC.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 + no-store, got %d", wC.Code)
	}

	// 4. Idempotency conflict -> 409
	rConf := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/schedules", bytes.NewBufferString(`{"schedule_id":"s1","dashboard_id":"d2","cron_expr":"0 9 * * 1"}`))
	rConf.Header.Set("Authorization", "Bearer "+tokA)
	rConf.Header.Set("Idempotency-Key", "idem-f23-1")
	wConf := httptest.NewRecorder()
	mux.ServeHTTP(wConf, rConf)
	if wConf.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", wConf.Code)
	}

	// 5. Cross-tenant isolation on alias route
	rB := httptest.NewRequest(http.MethodGet, AliasRoute+"/schedules", nil)
	rB.Header.Set("Authorization", "Bearer "+tokB)
	wB := httptest.NewRecorder()
	mux.ServeHTTP(wB, rB)
	if wB.Code != http.StatusOK || !bytes.Contains(wB.Body.Bytes(), []byte(`"count":0`)) {
		t.Fatalf("expected 0 schedules for tenant-b, got %d %s", wB.Code, wB.Body.String())
	}

	// 6. Degraded OWN-15 embed token returns 202 + OWN15_PROVIDER_UNAVAILABLE while still issuing valid RS256 JWT
	failOwn15 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failOwn15.Close()
	mBody, _ := json.Marshal(MintEmbedJWTRequest{DashboardID: "d1", TTLSeconds: 300, UpstreamURL: failOwn15.URL})
	rMint := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/embed-token", bytes.NewReader(mBody))
	rMint.Header.Set("Authorization", "Bearer "+tokA)
	wMint := httptest.NewRecorder()
	mux.ServeHTTP(wMint, rMint)
	if wMint.Code != http.StatusAccepted || !bytes.Contains(wMint.Body.Bytes(), []byte(ProviderUnavailable)) {
		t.Fatalf("expected 202 + %s, got %d %s", ProviderUnavailable, wMint.Code, wMint.Body.String())
	}

	// 7. Rate limit -> 429
	_, _, _, guardRL, muxRL, _ := newF23TestEnv(t, 0.01, 1)
	tokRL := issueF23Token(t, guardRL, "tenant-rl", "u-rl", []string{"viewer"})
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/jwks", nil)
		req.Header.Set("Authorization", "Bearer "+tokRL)
		rec := httptest.NewRecorder()
		muxRL.ServeHTTP(rec, req)
		if i == 1 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 on burst overflow, got %d", rec.Code)
		}
	}
}
