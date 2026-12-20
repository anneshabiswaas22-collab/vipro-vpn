// Package f24pdfexport implements R28-F24 (R01 Deterministic PDF & Branded Report Export).
// Part of #2 (R28-F24), Refs #18.
package f24pdfexport

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	vcrypto "github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/resilienthttp"
	bolt "go.etcd.io/bbolt"
)

const (
	// CanonicalRoute is the primary versioned HTTP route prefix for R28-F24.
	CanonicalRoute = "/api/v2/vipro_vpn/r01-deterministic-pdf-branded-report-export"
	// AliasRoute is the concise alias HTTP route prefix for R28-F24.
	AliasRoute = "/api/v2/vipro_vpn/pdf-export"
	// CloudEventType identifies emitted audit events for deterministic PDF exports.
	CloudEventType = "com.aether.r28.r01_deterministic_pdf_branded_report_export.v1"
	// ProviderUnavailable is returned in degraded fallback metadata when OWN-01 is unreachable.
	ProviderUnavailable = "OWN01_PROVIDER_UNAVAILABLE"

	jobsBucket       = "vipro_vpn_document_export_jobs_f24"
	idempotencyScope = "f24:exports"
	signingPurpose   = "f24:pdf-export:signature"
	maxBodyBytes     = 1 << 20 // 1 MiB
)

var (
	ErrNotFound         = errors.New("f24: export job not found")
	ErrVersionConflict  = errors.New("f24: version mismatch (optimistic lock conflict)")
	ErrSoftDeleted      = errors.New("f24: export job is soft-deleted and cannot be resurrected")
	ErrInvalidInput     = errors.New("f24: invalid export request")
	ErrTenantViolation  = errors.New("f24: tenant mismatch")
	allowedOperatorRole = []string{"operator", "admin"}
)

// DocumentNode is a deterministic AST element for report templates.
type DocumentNode struct {
	Type     string            `json:"type"`
	Text     string            `json:"text,omitempty"`
	Level    int               `json:"level,omitempty"`
	Attrs    map[string]string `json:"attrs,omitempty"`
	Children []DocumentNode    `json:"children,omitempty"`
}

// DocumentAST is the canonical intermediate representation for branded report exports.
type DocumentAST struct {
	Brand    string            `json:"brand,omitempty"`
	Subtitle string            `json:"subtitle,omitempty"`
	Meta     map[string]string `json:"meta,omitempty"`
	Nodes    []DocumentNode    `json:"nodes"`
}

// ExportJob mirrors vipro_vpn_document_export_jobs_f24 in bbolt.
type ExportJob struct {
	JobID          string     `json:"job_id"`
	TenantID       string     `json:"tenant_id"`
	TemplateName   string     `json:"template_name"`
	Title          string     `json:"title"`
	ASTJSON        string     `json:"ast_json"`
	RenderedHTML   string     `json:"rendered_html"`
	PDFSHA256      string     `json:"pdf_sha256"`
	Signature      string     `json:"signature"`
	Status         string     `json:"status"`
	ProviderStatus string     `json:"provider_status"`
	EventType      string     `json:"event_type"`
	Version        int        `json:"version"`
	DeletedAt      *time.Time `json:"deleted_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// CreateJobRequest is the payload for POST /jobs.
type CreateJobRequest struct {
	JobID        string      `json:"job_id,omitempty"`
	TemplateName string      `json:"template_name"`
	Title        string      `json:"title"`
	AST          DocumentAST `json:"ast"`
	Version      int         `json:"version,omitempty"`
}

// RenderRequest is the payload for POST /render.
type RenderRequest struct {
	TemplateName string      `json:"template_name"`
	Title        string      `json:"title"`
	AST          DocumentAST `json:"ast"`
}

// RenderResponse is returned by POST /render.
type RenderResponse struct {
	TemplateName   string `json:"template_name"`
	Title          string `json:"title"`
	RenderedHTML   string `json:"rendered_html"`
	PDFBase64      string `json:"pdf_base64"`
	PDFSHA256      string `json:"pdf_sha256"`
	Signature      string `json:"signature"`
	ProviderStatus string `json:"provider_status"`
	EventType      string `json:"event_type"`
}

// Config configures the F24 service.
type Config struct {
	DB               *bolt.DB
	MasterSecret     []byte
	ProviderEndpoint string
	RateLimitPerSec  float64
	RateLimitBurst   int
	HTTPClient       *resilienthttp.Client
	Now              func() time.Time
}

// Service implements R28-F24 persistence, deterministic rendering, OWN-01 fallback, and HTTP routing.
type Service struct {
	db               *bolt.DB
	guard            *auth.Guard
	idem             *idempotency.Store
	limiter          *ratelimit.Limiter
	httpClient       *resilienthttp.Client
	signingKey       []byte
	providerEndpoint string
	now              func() time.Time
}

// NewService initializes ACID bbolt buckets, auth guard, idempotency store, rate limiter, and derived signing key.
func NewService(cfg Config) (*Service, error) {
	if cfg.DB == nil {
		return nil, errors.New("f24: bbolt db is required")
	}
	guard, err := auth.NewGuard(cfg.DB, cfg.MasterSecret)
	if err != nil {
		return nil, err
	}
	idem, err := idempotency.NewStore(cfg.DB)
	if err != nil {
		return nil, err
	}
	sigKey, err := vcrypto.DerivePurposeKey(cfg.MasterSecret, signingPurpose)
	if err != nil {
		return nil, err
	}
	if err := cfg.DB.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists([]byte(jobsBucket))
		return err
	}); err != nil {
		return nil, err
	}

	rate := cfg.RateLimitPerSec
	if rate <= 0 {
		rate = 20
	}
	burst := cfg.RateLimitBurst
	if burst <= 0 {
		burst = 40
	}
	client := cfg.HTTPClient
	if client == nil {
		client = resilienthttp.NewClient(resilienthttp.Config{
			ProviderCode:         ProviderUnavailable,
			ConnectTimeout:       500 * time.Millisecond,
			RequestTimeout:       1500 * time.Millisecond,
			MaxRetries:           1,
			FailureLimit:         2,
			Window:               10 * time.Second,
			BaseBackoff:          5 * time.Millisecond,
			AllowLoopbackForTest: true,
		})
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	return &Service{
		db:               cfg.DB,
		guard:            guard,
		idem:             idem,
		limiter:          ratelimit.NewLimiter(rate, burst),
		httpClient:       client,
		signingKey:       sigKey,
		providerEndpoint: strings.TrimSpace(cfg.ProviderEndpoint),
		now:              nowFn,
	}, nil
}

// Guard returns the underlying auth.Guard for issuing session tokens in tests or routers.
func (s *Service) Guard() *auth.Guard {
	return s.guard
}

func jobCompositeKey(tenantID, jobID string) []byte {
	return []byte(tenantID + "\x00" + jobID)
}

func tenantPrefix(tenantID string) []byte {
	return []byte(tenantID + "\x00")
}

// canonicalASTJSON produces deterministic key-sorted JSON bytes for hashing and storage.
func canonicalASTJSON(ast DocumentAST) (string, error) {
	b, err := json.Marshal(ast)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// SerializeTemplateToHTML deterministically converts a report title, template name, and AST into escaped HTML.
func SerializeTemplateToHTML(templateName, title string, ast DocumentAST) string {
	var buf strings.Builder
	buf.WriteString("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">")
	buf.WriteString("<title>")
	buf.WriteString(html.EscapeString(title))
	buf.WriteString("</title></head><body data-template=\"")
	buf.WriteString(html.EscapeString(templateName))
	buf.WriteString("\">")

	buf.WriteString("<header>")
	if ast.Brand != "" {
		buf.WriteString("<div class=\"brand\">")
		buf.WriteString(html.EscapeString(ast.Brand))
		buf.WriteString("</div>")
	}
	buf.WriteString("<h1>")
	buf.WriteString(html.EscapeString(title))
	buf.WriteString("</h1>")
	if ast.Subtitle != "" {
		buf.WriteString("<p class=\"subtitle\">")
		buf.WriteString(html.EscapeString(ast.Subtitle))
		buf.WriteString("</p>")
	}
	if len(ast.Meta) > 0 {
		keys := make([]string, 0, len(ast.Meta))
		for k := range ast.Meta {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteString("<dl class=\"meta\">")
		for _, k := range keys {
			buf.WriteString("<dt>")
			buf.WriteString(html.EscapeString(k))
			buf.WriteString("</dt><dd>")
			buf.WriteString(html.EscapeString(ast.Meta[k]))
			buf.WriteString("</dd>")
		}
		buf.WriteString("</dl>")
	}
	buf.WriteString("</header><main>")
	for _, node := range ast.Nodes {
		writeNodeHTML(&buf, node)
	}
	buf.WriteString("</main></body></html>")
	return buf.String()
}

func writeNodeHTML(buf *strings.Builder, node DocumentNode) {
	tag := "p"
	switch strings.ToLower(strings.TrimSpace(node.Type)) {
	case "heading":
		lvl := node.Level
		if lvl < 1 {
			lvl = 2
		}
		if lvl > 6 {
			lvl = 6
		}
		tag = "h" + strconv.Itoa(lvl)
	case "section":
		tag = "section"
	case "list":
		tag = "ul"
	case "item":
		tag = "li"
	case "quote":
		tag = "blockquote"
	case "code":
		tag = "pre"
	default:
		tag = "p"
	}

	buf.WriteString("<")
	buf.WriteString(tag)
	if len(node.Attrs) > 0 {
		keys := make([]string, 0, len(node.Attrs))
		for k := range node.Attrs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			buf.WriteString(" ")
			buf.WriteString(html.EscapeString(k))
			buf.WriteString("=\"")
			buf.WriteString(html.EscapeString(node.Attrs[k]))
			buf.WriteString("\"")
		}
	}
	buf.WriteString(">")
	if node.Text != "" {
		buf.WriteString(html.EscapeString(node.Text))
	}
	for _, child := range node.Children {
		writeNodeHTML(buf, child)
	}
	buf.WriteString("</")
	buf.WriteString(tag)
	buf.WriteString(">")
}

func pdfEscape(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "(", "\\(")
	s = strings.ReplaceAll(s, ")", "\\)")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

func flattenNodeLines(node DocumentNode, lines *[]string) {
	if strings.TrimSpace(node.Text) != "" {
		*lines = append(*lines, strings.TrimSpace(node.Text))
	}
	for _, c := range node.Children {
		flattenNodeLines(c, lines)
	}
}

// BuildDeterministicPDF builds a byte-identical, valid minimal PDF-1.4 document with zero wall-clock timestamps.
func BuildDeterministicPDF(templateName, title string, ast DocumentAST) []byte {
	lines := make([]string, 0, len(ast.Nodes)+4)
	if ast.Brand != "" {
		lines = append(lines, ast.Brand)
	}
	lines = append(lines, title)
	if ast.Subtitle != "" {
		lines = append(lines, ast.Subtitle)
	}
	lines = append(lines, "Template: "+templateName)
	if len(ast.Meta) > 0 {
		keys := make([]string, 0, len(ast.Meta))
		for k := range ast.Meta {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			lines = append(lines, k+": "+ast.Meta[k])
		}
	}
	for _, node := range ast.Nodes {
		flattenNodeLines(node, &lines)
	}

	var stream bytes.Buffer
	stream.WriteString("BT\n/F1 12 Tf\n50 760 Td\n14 TL\n")
	for i, line := range lines {
		if i > 0 {
			stream.WriteString("T*\n")
		}
		stream.WriteString("(")
		stream.WriteString(pdfEscape(line))
		stream.WriteString(") Tj\n")
	}
	stream.WriteString("ET\n")
	streamBytes := stream.Bytes()

	objs := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", len(streamBytes), string(streamBytes)),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
	}

	var pdf bytes.Buffer
	pdf.WriteString("%PDF-1.4\n")
	offsets := make([]int, len(objs)+1)
	for i, obj := range objs {
		offsets[i+1] = pdf.Len()
		fmt.Fprintf(&pdf, "%d 0 obj\n%s\nendobj\n", i+1, obj)
	}
	xrefOffset := pdf.Len()
	fmt.Fprintf(&pdf, "xref\n0 %d\n", len(objs)+1)
	pdf.WriteString("0000000000 65535 f \n")
	for i := 1; i <= len(objs); i++ {
		fmt.Fprintf(&pdf, "%010d 00000 n \n", offsets[i])
	}
	fmt.Fprintf(&pdf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xrefOffset)
	return pdf.Bytes()
}

// renderWithFallback calls the OWN-01 external PDF renderer via resilienthttp.Client when configured,
// and gracefully falls back to the deterministic local builder with ProviderUnavailable status on failure.
func (s *Service) renderWithFallback(ctx context.Context, tenantID, templateName, title string, ast DocumentAST) ([]byte, string) {
	if s.providerEndpoint != "" {
		payload, err := json.Marshal(RenderRequest{
			TemplateName: templateName,
			Title:        title,
			AST:          ast,
		})
		if err == nil {
			req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, s.providerEndpoint, bytes.NewReader(payload))
			if reqErr == nil {
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("X-Vipro-Provider", "OWN-01")
				req.GetBody = func() (io.ReadCloser, error) {
					return io.NopCloser(bytes.NewReader(payload)), nil
				}
				resp, doErr := s.httpClient.Do(ctx, tenantID, req)
				if doErr == nil {
					defer resp.Body.Close()
					if resp.StatusCode >= 200 && resp.StatusCode < 300 {
						data, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
						if readErr == nil && bytes.HasPrefix(data, []byte("%PDF-")) {
							return data, "OWN01_REMOTE_OK"
						}
					}
				}
			}
		}
		return BuildDeterministicPDF(templateName, title, ast), ProviderUnavailable
	}
	return BuildDeterministicPDF(templateName, title, ast), "LOCAL_DETERMINISTIC"
}

// CreateOrUpdateJob persists a deterministic export job in bbolt with optimistic locking and soft-delete protection.
func (s *Service) CreateOrUpdateJob(ctx context.Context, tenantID string, req CreateJobRequest) (ExportJob, bool, error) {
	if tenantID == "" {
		return ExportJob{}, false, ErrTenantViolation
	}
	req.TemplateName = strings.TrimSpace(req.TemplateName)
	req.Title = strings.TrimSpace(req.Title)
	if req.TemplateName == "" || req.Title == "" {
		return ExportJob{}, false, ErrInvalidInput
	}

	astJSON, err := canonicalASTJSON(req.AST)
	if err != nil {
		return ExportJob{}, false, ErrInvalidInput
	}
	renderedHTML := SerializeTemplateToHTML(req.TemplateName, req.Title, req.AST)
	pdfBytes, providerStatus := s.renderWithFallback(ctx, tenantID, req.TemplateName, req.Title, req.AST)
	pdfDigest := vcrypto.SHA256Hex(pdfBytes)
	sig, err := vcrypto.SignHMACSHA256(s.signingKey, []byte(tenantID+"|"+req.TemplateName+"|"+pdfDigest))
	if err != nil {
		return ExportJob{}, false, err
	}

	jobID := strings.TrimSpace(req.JobID)
	if jobID == "" {
		jobID = "exp-" + vcrypto.SHA256Hex([]byte(tenantID + "|" + req.TemplateName + "|" + req.Title + "|" + pdfDigest))[:16]
	}

	now := s.now().UTC()
	var saved ExportJob
	created := false

	err = s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(jobsBucket))
		key := jobCompositeKey(tenantID, jobID)
		raw := b.Get(key)
		if raw == nil {
			created = true
			saved = ExportJob{
				JobID:          jobID,
				TenantID:       tenantID,
				TemplateName:   req.TemplateName,
				Title:          req.Title,
				ASTJSON:        astJSON,
				RenderedHTML:   renderedHTML,
				PDFSHA256:      pdfDigest,
				Signature:      sig,
				Status:         "completed",
				ProviderStatus: providerStatus,
				EventType:      CloudEventType,
				Version:        1,
				CreatedAt:      now,
				UpdatedAt:      now,
			}
		} else {
			var existing ExportJob
			if err := json.Unmarshal(raw, &existing); err != nil {
				return err
			}
			if existing.DeletedAt != nil {
				return ErrSoftDeleted
			}
			if req.Version != existing.Version {
				return ErrVersionConflict
			}
			existing.TemplateName = req.TemplateName
			existing.Title = req.Title
			existing.ASTJSON = astJSON
			existing.RenderedHTML = renderedHTML
			existing.PDFSHA256 = pdfDigest
			existing.Signature = sig
			existing.ProviderStatus = providerStatus
			existing.Version++
			existing.UpdatedAt = now
			saved = existing
		}
		enc, err := json.Marshal(saved)
		if err != nil {
			return err
		}
		return b.Put(key, enc)
	})
	if err != nil {
		return ExportJob{}, false, err
	}
	return saved, created, nil
}

// GetJob retrieves a non-deleted export job scoped strictly to tenantID.
func (s *Service) GetJob(tenantID, jobID string) (ExportJob, error) {
	if tenantID == "" || jobID == "" {
		return ExportJob{}, ErrNotFound
	}
	var job ExportJob
	err := s.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket([]byte(jobsBucket)).Get(jobCompositeKey(tenantID, jobID))
		if raw == nil {
			return ErrNotFound
		}
		if err := json.Unmarshal(raw, &job); err != nil {
			return err
		}
		if job.DeletedAt != nil {
			return ErrNotFound
		}
		return nil
	})
	if err != nil {
		return ExportJob{}, err
	}
	return job, nil
}

// ListJobs returns all non-deleted export jobs belonging to tenantID.
func (s *Service) ListJobs(tenantID string) ([]ExportJob, error) {
	out := make([]ExportJob, 0)
	prefix := tenantPrefix(tenantID)
	err := s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket([]byte(jobsBucket)).Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var job ExportJob
			if err := json.Unmarshal(v, &job); err != nil {
				return err
			}
			if job.DeletedAt == nil {
				out = append(out, job)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// SoftDeleteJob marks an export job as deleted with optimistic version locking.
func (s *Service) SoftDeleteJob(tenantID, jobID string, expectedVersion int) (ExportJob, error) {
	if tenantID == "" || jobID == "" {
		return ExportJob{}, ErrNotFound
	}
	var deleted ExportJob
	now := s.now().UTC()
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(jobsBucket))
		key := jobCompositeKey(tenantID, jobID)
		raw := b.Get(key)
		if raw == nil {
			return ErrNotFound
		}
		var job ExportJob
		if err := json.Unmarshal(raw, &job); err != nil {
			return err
		}
		if job.DeletedAt != nil {
			return ErrSoftDeleted
		}
		if expectedVersion > 0 && job.Version != expectedVersion {
			return ErrVersionConflict
		}
		job.DeletedAt = &now
		job.Status = "deleted"
		job.Version++
		job.UpdatedAt = now
		enc, err := json.Marshal(job)
		if err != nil {
			return err
		}
		deleted = job
		return b.Put(key, enc)
	})
	if err != nil {
		return ExportJob{}, err
	}
	return deleted, nil
}

// RegisterRoutes mounts canonical and alias routes protected by fail-closed auth middleware.
func (s *Service) RegisterRoutes(mux *http.ServeMux) {
	for _, prefix := range []string{CanonicalRoute, AliasRoute} {
		mux.Handle(prefix+"/jobs", s.guard.Middleware(allowedOperatorRole, http.HandlerFunc(s.handleJobs)))
		mux.Handle(prefix+"/jobs/", s.guard.Middleware(allowedOperatorRole, http.HandlerFunc(s.handleJobByID)))
		mux.Handle(prefix+"/render", s.guard.Middleware(allowedOperatorRole, http.HandlerFunc(s.handleRender)))
	}
}

func (s *Service) checkRateLimit(w http.ResponseWriter, tenantID string) bool {
	allowed, retryAfter := s.limiter.Allow(tenantID)
	if !allowed {
		secs := int(retryAfter.Seconds())
		if secs < 1 {
			secs = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeJSON(w, http.StatusTooManyRequests, map[string]string{
			"error": "RATE_LIMITED",
		})
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeRawJSON(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func extractJobID(path string) string {
	idx := strings.Index(path, "/jobs/")
	if idx < 0 {
		return ""
	}
	id := strings.TrimPrefix(path[idx+len("/jobs/"):], "/")
	if slash := strings.Index(id, "/"); slash >= 0 {
		id = id[:slash]
	}
	return strings.TrimSpace(id)
}

func (s *Service) handleJobs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "UNAUTHENTICATED"})
		return
	}
	if !s.checkRateLimit(w, principal.TenantID) {
		return
	}

	switch r.Method {
	case http.MethodGet:
		jobs, err := s.ListJobs(principal.TenantID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "INTERNAL_ERROR"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"jobs": jobs, "count": len(jobs)})

	case http.MethodPost:
		bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
		if err != nil || len(bodyBytes) > maxBodyBytes {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "INVALID_BODY"})
			return
		}
		idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
		if idemKey != "" {
			rec, found, err := s.idem.Lookup(principal.TenantID, idempotencyScope, idemKey, bodyBytes)
			if errors.Is(err, idempotency.ErrConflict) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "IDEMPOTENCY_CONFLICT"})
				return
			}
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "INTERNAL_ERROR"})
				return
			}
			if found {
				w.Header().Set("X-Idempotency-Replayed", "true")
				writeRawJSON(w, rec.StatusCode, rec.ResponseBody)
				return
			}
		}

		var req CreateJobRequest
		if err := json.Unmarshal(bodyBytes, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "INVALID_JSON"})
			return
		}
		job, created, err := s.CreateOrUpdateJob(r.Context(), principal.TenantID, req)
		if err != nil {
			switch {
			case errors.Is(err, ErrInvalidInput):
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			case errors.Is(err, ErrVersionConflict), errors.Is(err, ErrSoftDeleted):
				writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
			default:
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "INTERNAL_ERROR"})
			}
			return
		}
		status := http.StatusOK
		if created {
			status = http.StatusCreated
		}
		respBytes, err := json.Marshal(job)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "INTERNAL_ERROR"})
			return
		}
		if idemKey != "" {
			if err := s.idem.Save(principal.TenantID, idempotencyScope, idemKey, bodyBytes, status, respBytes, idempotency.DefaultTTL); err != nil {
				if errors.Is(err, idempotency.ErrConflict) {
					writeJSON(w, http.StatusConflict, map[string]string{"error": "IDEMPOTENCY_CONFLICT"})
					return
				}
			}
		}
		writeRawJSON(w, status, respBytes)

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "METHOD_NOT_ALLOWED"})
	}
}

func (s *Service) handleJobByID(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "UNAUTHENTICATED"})
		return
	}
	if !s.checkRateLimit(w, principal.TenantID) {
		return
	}

	jobID := extractJobID(r.URL.Path)
	if jobID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "MISSING_JOB_ID"})
		return
	}

	switch r.Method {
	case http.MethodGet:
		job, err := s.GetJob(principal.TenantID, jobID)
		if errors.Is(err, ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "NOT_FOUND"})
			return
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "INTERNAL_ERROR"})
			return
		}
		writeJSON(w, http.StatusOK, job)

	case http.MethodDelete:
		expectedVersion := 0
		if v := strings.TrimSpace(r.URL.Query().Get("version")); v != "" {
			parsed, err := strconv.Atoi(v)
			if err != nil || parsed < 1 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "INVALID_VERSION"})
				return
			}
			expectedVersion = parsed
		}
		job, err := s.SoftDeleteJob(principal.TenantID, jobID, expectedVersion)
		if err != nil {
			switch {
			case errors.Is(err, ErrNotFound):
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "NOT_FOUND"})
			case errors.Is(err, ErrVersionConflict), errors.Is(err, ErrSoftDeleted):
				writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
			default:
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "INTERNAL_ERROR"})
			}
			return
		}
		writeJSON(w, http.StatusOK, job)

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "METHOD_NOT_ALLOWED"})
	}
}

func (s *Service) handleRender(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "UNAUTHENTICATED"})
		return
	}
	if !s.checkRateLimit(w, principal.TenantID) {
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "METHOD_NOT_ALLOWED"})
		return
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil || len(bodyBytes) > maxBodyBytes {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "INVALID_BODY"})
		return
	}
	var req RenderRequest
	if err := json.Unmarshal(bodyBytes, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "INVALID_JSON"})
		return
	}
	req.TemplateName = strings.TrimSpace(req.TemplateName)
	req.Title = strings.TrimSpace(req.Title)
	if req.TemplateName == "" || req.Title == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": ErrInvalidInput.Error()})
		return
	}

	renderedHTML := SerializeTemplateToHTML(req.TemplateName, req.Title, req.AST)
	pdfBytes, providerStatus := s.renderWithFallback(r.Context(), principal.TenantID, req.TemplateName, req.Title, req.AST)
	digest := vcrypto.SHA256Hex(pdfBytes)
	sig, err := vcrypto.SignHMACSHA256(s.signingKey, []byte(principal.TenantID+"|"+req.TemplateName+"|"+digest))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "INTERNAL_ERROR"})
		return
	}

	writeJSON(w, http.StatusOK, RenderResponse{
		TemplateName:   req.TemplateName,
		Title:          req.Title,
		RenderedHTML:   renderedHTML,
		PDFBase64:      base64.StdEncoding.EncodeToString(pdfBytes),
		PDFSHA256:      digest,
		Signature:      sig,
		ProviderStatus: providerStatus,
		EventType:      CloudEventType,
	})
}
