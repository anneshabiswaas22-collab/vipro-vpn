// Package f24pdfexport tests R28-F24 (R01 Deterministic PDF & Branded Report Export).
// Part of #2 (R28-F24), Refs #18.
package f24pdfexport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	vcrypto "github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	bolt "go.etcd.io/bbolt"
)

var testMasterSecret = []byte("vipro-f24-test-master-secret-32-bytes-minimum!")

func sampleAST() DocumentAST {
	return DocumentAST{
		Brand:    "Vipro VPN",
		Subtitle: "Quarterly Compliance Summary",
		Meta: map[string]string{
			"quarter": "2026-Q4",
			"region":  "global",
		},
		Nodes: []DocumentNode{
			{Type: "heading", Level: 2, Text: "Executive Overview"},
			{Type: "paragraph", Text: "Zero-trust tunnel SLA maintained at 99.99%."},
			{
				Type: "list",
				Children: []DocumentNode{
					{Type: "item", Text: "All key rotations completed"},
					{Type: "item", Text: "No cross-tenant violations detected"},
				},
			},
		},
	}
}

func openTestService(t *testing.T, dbPath string, providerEndpoint string, rate float64, burst int) (*bolt.DB, *Service) {
	t.Helper()
	db, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("open bbolt: %v", err)
	}
	svc, err := NewService(Config{
		DB:               db,
		MasterSecret:     testMasterSecret,
		ProviderEndpoint: providerEndpoint,
		RateLimitPerSec:  rate,
		RateLimitBurst:   burst,
	})
	if err != nil {
		_ = db.Close()
		t.Fatalf("new service: %v", err)
	}
	return db, svc
}

func issueToken(t *testing.T, svc *Service, tenantID, actorID string) string {
	t.Helper()
	tok, err := svc.Guard().IssueSessionToken(auth.Principal{
		TenantID: tenantID,
		ActorID:  actorID,
		Roles:    []string{"operator"},
	}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

// Tier 1: Unit tests for deterministic HTML/PDF rendering and SHA-256 repeatability.
func TestUnitDeterministicHTMLAndPDFRepeatability(t *testing.T) {
	ast1 := sampleAST()
	ast2 := DocumentAST{
		Brand:    ast1.Brand,
		Subtitle: ast1.Subtitle,
		Meta: map[string]string{
			"region":  "global",
			"quarter": "2026-Q4",
		},
		Nodes: ast1.Nodes,
	}

	html1 := SerializeTemplateToHTML("compliance-v1", "Audit Report <Q4>", ast1)
	html2 := SerializeTemplateToHTML("compliance-v1", "Audit Report <Q4>", ast2)
	if html1 != html2 {
		t.Fatalf("HTML serialization is not deterministic")
	}
	if !strings.Contains(html1, "&lt;Q4&gt;") {
		t.Fatalf("expected HTML escaping for title, got: %s", html1)
	}

	pdf1 := BuildDeterministicPDF("compliance-v1", "Audit Report", ast1)
	pdf2 := BuildDeterministicPDF("compliance-v1", "Audit Report", ast2)
	if !bytes.HasPrefix(pdf1, []byte("%PDF-1.4\n")) {
		t.Fatalf("expected PDF-1.4 header")
	}
	h1 := vcrypto.SHA256Hex(pdf1)
	h2 := vcrypto.SHA256Hex(pdf2)
	if h1 != h2 {
		t.Fatalf("PDF SHA-256 mismatch: %s vs %s", h1, h2)
	}
}

// Tier 2: Integration tests for bbolt persistence across reopen, optimistic locking, soft-delete non-resurrection, and OWN-01 fallback.
func TestIntegrationPersistenceLockingSoftDeleteAndFallback(t *testing.T) {
	failingProvider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failingProvider.Close()

	dbPath := filepath.Join(t.TempDir(), "f24_integration.db")
	db, svc := openTestService(t, dbPath, failingProvider.URL, 50, 50)

	createdJob, created, err := svc.CreateOrUpdateJob(context.Background(), "tenant-alpha", CreateJobRequest{
		JobID:        "job-001",
		TemplateName: "compliance-v1",
		Title:        "Q4 Export",
		AST:          sampleAST(),
	})
	if err != nil {
		t.Fatalf("create job: %v", err)
	}
	if !created {
		t.Fatalf("expected created=true")
	}
	if createdJob.ProviderStatus != ProviderUnavailable {
		t.Fatalf("expected fallback status %s, got %s", ProviderUnavailable, createdJob.ProviderStatus)
	}
	if createdJob.Version != 1 {
		t.Fatalf("expected version 1, got %d", createdJob.Version)
	}

	// Reopen bbolt to confirm durable persistence.
	if err := db.Close(); err != nil {
		t.Fatalf("close db: %v", err)
	}
	db2, svc2 := openTestService(t, dbPath, "", 50, 50)
	defer func() { _ = db2.Close() }()

	got, err := svc2.GetJob("tenant-alpha", "job-001")
	if err != nil {
		t.Fatalf("get after reopen: %v", err)
	}
	if got.PDFSHA256 != createdJob.PDFSHA256 {
		t.Fatalf("sha256 mismatch after reopen: %s vs %s", got.PDFSHA256, createdJob.PDFSHA256)
	}

	// Optimistic lock conflict (stale version 0 vs stored version 1).
	_, _, err = svc2.CreateOrUpdateJob(context.Background(), "tenant-alpha", CreateJobRequest{
		JobID:        "job-001",
		TemplateName: "compliance-v1",
		Title:        "Q4 Export Updated",
		AST:          sampleAST(),
		Version:      99,
	})
	if !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("expected ErrVersionConflict, got %v", err)
	}

	// Valid update increments version to 2.
	updated, created, err := svc2.CreateOrUpdateJob(context.Background(), "tenant-alpha", CreateJobRequest{
		JobID:        "job-001",
		TemplateName: "compliance-v1",
		Title:        "Q4 Export Updated",
		AST:          sampleAST(),
		Version:      1,
	})
	if err != nil || created || updated.Version != 2 {
		t.Fatalf("expected updated v2, got created=%v v=%d err=%v", created, updated.Version, err)
	}

	// Soft-delete and verify non-resurrection.
	if _, err := svc2.SoftDeleteJob("tenant-alpha", "job-001", 2); err != nil {
		t.Fatalf("soft delete: %v", err)
	}
	if _, err := svc2.GetJob("tenant-alpha", "job-001"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after soft delete, got %v", err)
	}
	_, _, err = svc2.CreateOrUpdateJob(context.Background(), "tenant-alpha", CreateJobRequest{
		JobID:        "job-001",
		TemplateName: "compliance-v1",
		Title:        "Attempt Resurrection",
		AST:          sampleAST(),
		Version:      3,
	})
	if !errors.Is(err, ErrSoftDeleted) {
		t.Fatalf("expected ErrSoftDeleted on resurrection attempt, got %v", err)
	}
}

// Tier 3: HTTP contract tests covering 401/401-spoof/400/409-idem/429/201/200, tenant isolation, and Cache-Control.
func TestHTTPContractSecurityAndIdempotency(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "f24_http.db")
	db, svc := openTestService(t, dbPath, "", 100, 100)
	defer func() { _ = db.Close() }()

	mux := http.NewServeMux()
	svc.RegisterRoutes(mux)

	tokA := issueToken(t, svc, "tenant-a", "actor-a")
	tokB := issueToken(t, svc, "tenant-b", "actor-b")

	// 1. Missing auth -> 401.
	req := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/jobs", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 missing auth, got %d", rec.Code)
	}

	// 2. Spoofed headers with valid token -> 401.
	req = httptest.NewRequest(http.MethodGet, AliasRoute+"/jobs", nil)
	req.Header.Set("Authorization", "Bearer "+tokA)
	req.Header.Set("X-Tenant-Id", "tenant-b")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 spoofed header, got %d", rec.Code)
	}

	// 3. Invalid payload -> 400.
	req = httptest.NewRequest(http.MethodPost, CanonicalRoute+"/jobs", strings.NewReader(`{"title":""}`))
	req.Header.Set("Authorization", "Bearer "+tokA)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid payload, got %d", rec.Code)
	}

	// 4. Create job with Idempotency-Key -> 201 + Cache-Control: no-store.
	bodyBytes, err := json.Marshal(CreateJobRequest{
		JobID:        "http-job-1",
		TemplateName: "branded-v1",
		Title:        "Monthly SLA",
		AST:          sampleAST(),
	})
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	req = httptest.NewRequest(http.MethodPost, CanonicalRoute+"/jobs", bytes.NewReader(bodyBytes))
	req.Header.Set("Authorization", "Bearer "+tokA)
	req.Header.Set("Idempotency-Key", "idem-key-1")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 create, got %d body=%s", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", cc)
	}

	// 5. Idempotent replay with identical payload -> 201 replayed.
	req = httptest.NewRequest(http.MethodPost, CanonicalRoute+"/jobs", bytes.NewReader(bodyBytes))
	req.Header.Set("Authorization", "Bearer "+tokA)
	req.Header.Set("Idempotency-Key", "idem-key-1")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated || rec.Header().Get("X-Idempotency-Replayed") != "true" {
		t.Fatalf("expected 201 replayed, got %d replay=%s", rec.Code, rec.Header().Get("X-Idempotency-Replayed"))
	}

	// 6. Idempotency collision with different payload -> 409.
	conflictBytes, _ := json.Marshal(CreateJobRequest{
		JobID:        "http-job-2",
		TemplateName: "branded-v1",
		Title:        "Different SLA",
		AST:          sampleAST(),
	})
	req = httptest.NewRequest(http.MethodPost, CanonicalRoute+"/jobs", bytes.NewReader(conflictBytes))
	req.Header.Set("Authorization", "Bearer "+tokA)
	req.Header.Set("Idempotency-Key", "idem-key-1")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 idempotency conflict, got %d", rec.Code)
	}

	// 7. Tenant isolation: tenant-b cannot read tenant-a job.
	req = httptest.NewRequest(http.MethodGet, CanonicalRoute+"/jobs/http-job-1", nil)
	req.Header.Set("Authorization", "Bearer "+tokB)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 tenant isolation, got %d", rec.Code)
	}

	// 8. POST /render via AliasRoute -> 200 with Cache-Control: no-store.
	renderBody, _ := json.Marshal(RenderRequest{
		TemplateName: "branded-v1",
		Title:        "Preview Report",
		AST:          sampleAST(),
	})
	req = httptest.NewRequest(http.MethodPost, AliasRoute+"/render", bytes.NewReader(renderBody))
	req.Header.Set("Authorization", "Bearer "+tokA)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 render, got %d body=%s", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on render, got %q", cc)
	}

	// 9. Rate limit -> 429.
	rlDBPath := filepath.Join(t.TempDir(), "f24_rl.db")
	rlDB, rlSvc := openTestService(t, rlDBPath, "", 0.01, 1)
	defer func() { _ = rlDB.Close() }()
	rlMux := http.NewServeMux()
	rlSvc.RegisterRoutes(rlMux)
	rlTok := issueToken(t, rlSvc, "tenant-rl", "actor-rl")

	req = httptest.NewRequest(http.MethodGet, CanonicalRoute+"/jobs", nil)
	req.Header.Set("Authorization", "Bearer "+rlTok)
	rec = httptest.NewRecorder()
	rlMux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on first rate-limit request, got %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, CanonicalRoute+"/jobs", nil)
	req.Header.Set("Authorization", "Bearer "+rlTok)
	rec = httptest.NewRecorder()
	rlMux.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on second rate-limit request, got %d", rec.Code)
	}
}
