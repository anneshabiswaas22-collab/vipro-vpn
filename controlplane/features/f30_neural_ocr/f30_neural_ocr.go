package f30_neural_ocr

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/resilienthttp"
)

const (
	// CanonicalRoute is the primary R28-F30 endpoint.
	CanonicalRoute = "/api/v2/vipro_vpn/r34-neural-ocr-r43-attachment-ingestion"
	// AliasRoute is the shorthand ingestion endpoint.
	AliasRoute = "/api/v2/ingest/ocr"

	// ProviderCode identifies the upstream OCR/PDF operations provider.
	ProviderCode = "OWN-02"
	// ContractRef identifies the versioned contract for OWN-02 HTTP calls.
	ContractRef = "contracts.pdf.ops.http.v1"
	// CloudEventType is emitted for every lifecycle transition.
	CloudEventType = "com.aether.r28.r34_neural_ocr_r43_attachment_ingestion.v1"

	// Confidence-routed OCR engine tiers.
	TierTesseract = "tesseract-cpu-fast"
	TierSurya     = "surya-layout"
	TierPaddle    = "paddle-ocr"
	TierMiniCPM   = "minicpm-v-neural"

	// Job statuses.
	StatusPending    = "pending"
	StatusProcessing = "processing"
	StatusCompleted  = "completed"
	StatusDegraded   = "degraded"
	StatusFailed     = "failed"

	// Error codes.
	ErrCodeProviderUnavailable = "OWN02_PROVIDER_UNAVAILABLE"
	ErrCodeIdempotencyMismatch = "IDEMPOTENCY_KEY_MISMATCH"
	ErrCodeVersionConflict     = "VERSION_CONFLICT"
	ErrCodeRateLimitExceeded   = "RATE_LIMIT_EXCEEDED"
	ErrCodeUnsupportedMIME     = "UNSUPPORTED_MEDIA_TYPE"
	ErrCodePayloadTooLarge     = "PAYLOAD_TOO_LARGE"
	ErrCodeInvalidRequest      = "INVALID_REQUEST"
	ErrCodeNotFound            = "NOT_FOUND"
	ErrCodeInternal            = "INTERNAL_ERROR"

	// DefaultMaxAttachmentBytes caps decoded attachment size at 15 MiB.
	DefaultMaxAttachmentBytes int64 = 15 * 1024 * 1024
	idempotencyScope                = "f30_neural_ocr_ingest"
)

var (
	bucketJobs   = []byte("f30_ocr_jobs_v1")
	bucketEvents = []byte("f30_ocr_events_v1")

	allowedMIMETypes = map[string]bool{
		"application/pdf": true,
		"image/png":       true,
		"image/jpeg":      true,
		"image/webp":      true,
	}

	validEngineTiers = map[string]bool{
		TierTesseract: true,
		TierSurya:     true,
		TierPaddle:    true,
		TierMiniCPM:   true,
	}

	readRoles  = []string{"viewer", "operator", "admin", "ocr_reader", "ocr_writer"}
	writeRoles = []string{"operator", "admin", "ocr_writer"}
)

// BoundingBox represents a normalized word bounding box in [0.0, 1.0] page coordinates.
type BoundingBox struct {
	PageNumber int     `json:"page_number"`
	X          float64 `json:"x"`
	Y          float64 `json:"y"`
	Width      float64 `json:"width"`
	Height     float64 `json:"height"`
	Text       string  `json:"text"`
	Confidence float64 `json:"confidence"`
}

// OCRJob is the durable record persisted in bbolt for each attachment ingestion job.
type OCRJob struct {
	ID                   string        `json:"id"`
	TenantID             string        `json:"tenant_id"`
	ActorID              string        `json:"actor_id"`
	IdempotencyKey       string        `json:"idempotency_key,omitempty"`
	Filename             string        `json:"filename"`
	MimeType             string        `json:"mime_type"`
	SizeBytes            int64         `json:"size_bytes"`
	DocumentDigest       string        `json:"document_digest"`
	Status               string        `json:"status"`
	EngineTier           string        `json:"engine_tier"`
	ConfidenceScore      float64       `json:"confidence_score"`
	ExtractedText        string        `json:"extracted_text"`
	MarkdownTables       string        `json:"markdown_tables"`
	BoundingBoxes        []BoundingBox `json:"bounding_boxes"`
	ProviderCode         string        `json:"provider_code"`
	ContractRef          string        `json:"contract_ref"`
	CloudEventType       string        `json:"cloudevent_type"`
	DegradedFallbackUsed bool          `json:"degraded_fallback_used"`
	ErrorCode            string        `json:"error_code,omitempty"`
	AuditChecksum        string        `json:"audit_checksum"`
	HMACSignature        string        `json:"hmac_signature,omitempty"`
	Version              int           `json:"version"`
	CreatedAt            time.Time     `json:"created_at"`
	UpdatedAt            time.Time     `json:"updated_at"`
	DeletedAt            *time.Time    `json:"deleted_at,omitempty"`
}

// CloudEvent captures an immutable audit envelope stored alongside job mutations.
type CloudEvent struct {
	SpecVersion string    `json:"specversion"`
	ID          string    `json:"id"`
	Source      string    `json:"source"`
	Type        string    `json:"type"`
	Time        time.Time `json:"time"`
	TenantID    string    `json:"tenant_id"`
	Subject     string    `json:"subject"`
	Action      string    `json:"action"`
	Checksum    string    `json:"checksum"`
}

// IngestRequest is the JSON payload for POST ingestion.
type IngestRequest struct {
	Filename            string        `json:"filename"`
	MimeType            string        `json:"mime_type"`
	ContentBase64       string        `json:"content_base64"`
	EstimatedConfidence *float64      `json:"estimated_confidence,omitempty"`
	TextHint            string        `json:"text_hint,omitempty"`
	BoundingBoxes       []BoundingBox `json:"bounding_boxes,omitempty"`
}

// PatchRequest updates or re-routes an existing OCR job with optimistic locking.
type PatchRequest struct {
	Version         int      `json:"version"`
	EngineTier      string   `json:"engine_tier,omitempty"`
	ConfidenceScore *float64 `json:"confidence_score,omitempty"`
	ExtractedText   *string  `json:"extracted_text,omitempty"`
	MarkdownTables  *string  `json:"markdown_tables,omitempty"`
}

type own02Request struct {
	Filename       string `json:"filename"`
	MimeType       string `json:"mime_type"`
	DocumentDigest string `json:"document_digest"`
	ContentBase64  string `json:"content_base64"`
	ContractRef    string `json:"contract_ref"`
}

type own02Response struct {
	ConfidenceScore float64       `json:"confidence_score"`
	EngineTier      string        `json:"engine_tier"`
	ExtractedText   string        `json:"extracted_text"`
	MarkdownTables  string        `json:"markdown_tables"`
	BoundingBoxes   []BoundingBox `json:"bounding_boxes"`
}

// Config configures the F30 neural OCR service.
type Config struct {
	DB                   *bolt.DB
	Guard                *auth.Guard
	Idempotency          *idempotency.Store
	Limiter              *ratelimit.Limiter
	HTTPClient           *resilienthttp.Client
	SigningKey           []byte
	ProviderURL          string
	AllowLoopbackForTest bool
	MaxAttachmentBytes   int64
	Now                  func() time.Time
}

// Service implements R28-F30 neural OCR and attachment ingestion handlers.
type Service struct {
	db            *bolt.DB
	guard         *auth.Guard
	idem          *idempotency.Store
	limiter       *ratelimit.Limiter
	httpClient    *resilienthttp.Client
	signingKey    []byte
	providerURL   string
	allowLoopback bool
	maxBytes      int64
	now           func() time.Time
}

// NewService initializes durable bbolt buckets and returns a ready Service.
func NewService(cfg Config) (*Service, error) {
	if cfg.DB == nil {
		return nil, errors.New("f30_neural_ocr: bbolt DB is required")
	}
	if cfg.Guard == nil {
		return nil, errors.New("f30_neural_ocr: auth guard is required")
	}

	err := cfg.DB.Update(func(tx *bolt.Tx) error {
		if _, e := tx.CreateBucketIfNotExists(bucketJobs); e != nil {
			return e
		}
		_, e := tx.CreateBucketIfNotExists(bucketEvents)
		return e
	})
	if err != nil {
		return nil, fmt.Errorf("f30_neural_ocr: init buckets: %w", err)
	}

	idem := cfg.Idempotency
	if idem == nil {
		idem, err = idempotency.NewStore(cfg.DB)
		if err != nil {
			return nil, fmt.Errorf("f30_neural_ocr: init idempotency store: %w", err)
		}
	}

	limiter := cfg.Limiter
	if limiter == nil {
		limiter = ratelimit.NewLimiter(10, 20)
	}

	client := cfg.HTTPClient
	if client == nil {
		client = resilienthttp.NewClient(resilienthttp.Config{
			ProviderCode:         "OWN02",
			ConnectTimeout:       1500 * time.Millisecond,
			RequestTimeout:       30 * time.Second,
			MaxRetries:           3,
			FailureLimit:         5,
			Window:               30 * time.Second,
			BaseBackoff:          50 * time.Millisecond,
			AllowLoopbackForTest: cfg.AllowLoopbackForTest,
		})
	}

	maxBytes := cfg.MaxAttachmentBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxAttachmentBytes
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	return &Service{
		db:            cfg.DB,
		guard:         cfg.Guard,
		idem:          idem,
		limiter:       limiter,
		httpClient:    client,
		signingKey:    append([]byte(nil), cfg.SigningKey...),
		providerURL:   strings.TrimSpace(cfg.ProviderURL),
		allowLoopback: cfg.AllowLoopbackForTest,
		maxBytes:      maxBytes,
		now:           nowFn,
	}, nil
}

// RegisterRoutes mounts both the canonical and alias routes on mux.
func (s *Service) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc(CanonicalRoute, s.dispatch)
	mux.HandleFunc(CanonicalRoute+"/", s.dispatch)
	mux.HandleFunc(AliasRoute, s.dispatch)
	mux.HandleFunc(AliasRoute+"/", s.dispatch)
}

func (s *Service) dispatch(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	switch r.Method {
	case http.MethodPost:
		s.guard.Middleware(writeRoles, http.HandlerFunc(s.handlePost)).ServeHTTP(w, r)
	case http.MethodGet:
		s.guard.Middleware(readRoles, http.HandlerFunc(s.handleGet)).ServeHTTP(w, r)
	case http.MethodPatch:
		s.guard.Middleware(writeRoles, http.HandlerFunc(s.handlePatch)).ServeHTTP(w, r)
	case http.MethodDelete:
		s.guard.Middleware(writeRoles, http.HandlerFunc(s.handleDelete)).ServeHTTP(w, r)
	default:
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
	}
}

// SelectEngineTier routes extraction jobs across OCR tiers by confidence score.
func SelectEngineTier(confidence float64) string {
	c := clamp01(confidence)
	switch {
	case c >= 0.85:
		return TierTesseract
	case c >= 0.70:
		return TierSurya
	case c >= 0.50:
		return TierPaddle
	default:
		return TierMiniCPM
	}
}

// ExtractMarkdownTable converts delimited text lines into a deterministic GFM Markdown table.
func ExtractMarkdownTable(text string) string {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	var rows [][]string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		var cols []string
		switch {
		case strings.Contains(trimmed, "\t"):
			cols = strings.Split(trimmed, "\t")
		case strings.Contains(trimmed, "|"):
			raw := strings.Split(strings.Trim(trimmed, "|"), "|")
			cols = raw
		default:
			continue
		}
		if len(cols) < 2 {
			continue
		}
		cleaned := make([]string, 0, len(cols))
		isSep := true
		for _, col := range cols {
			v := strings.TrimSpace(col)
			cleaned = append(cleaned, v)
			if strings.Trim(v, "-: ") != "" {
				isSep = false
			}
		}
		if isSep {
			continue
		}
		rows = append(rows, cleaned)
	}
	if len(rows) < 2 {
		return ""
	}
	colCount := len(rows[0])
	var b strings.Builder
	writeRow := func(r []string) {
		b.WriteString("|")
		for i := 0; i < colCount; i++ {
			cell := ""
			if i < len(r) {
				cell = r[i]
			}
			b.WriteString(" ")
			b.WriteString(cell)
			b.WriteString(" |")
		}
		b.WriteString("\n")
	}
	writeRow(rows[0])
	sep := make([]string, colCount)
	for i := range sep {
		sep[i] = "---"
	}
	writeRow(sep)
	for _, r := range rows[1:] {
		writeRow(r)
	}
	return strings.TrimSuffix(b.String(), "\n")
}

func (s *Service) handlePost(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok || principal.TenantID == "" {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}

	if allowed, retryAfter := s.limiter.Allow(principal.TenantID); !allowed {
		secs := int(math.Ceil(retryAfter.Seconds()))
		if secs < 1 {
			secs = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		auth.WriteJSONError(w, http.StatusTooManyRequests, ErrCodeRateLimitExceeded, "tenant rate limit exceeded")
		return
	}

	// Bound request body read to accommodate base64 overhead (~4/3) plus metadata.
	maxBody := (s.maxBytes*4)/3 + 128*1024
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, ErrCodeInvalidRequest, "failed to read request body")
		return
	}
	if int64(len(rawBody)) > maxBody {
		auth.WriteJSONError(w, http.StatusRequestEntityTooLarge, ErrCodePayloadTooLarge, "request body exceeds maximum allowed size")
		return
	}

	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idemKey != "" {
		rec, found, lookupErr := s.idem.Lookup(principal.TenantID, idempotencyScope, idemKey, rawBody)
		if lookupErr != nil {
			auth.WriteJSONError(w, http.StatusConflict, ErrCodeIdempotencyMismatch, "idempotency key reused with different payload")
			return
		}
		if found {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Idempotency-Replayed", "true")
			status := rec.StatusCode
			if status == 0 {
				status = http.StatusOK
			}
			w.WriteHeader(status)
			_, _ = w.Write(rec.ResponseBody)
			return
		}
	}

	var req IngestRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, ErrCodeInvalidRequest, "invalid JSON payload")
		return
	}

	req.Filename = strings.TrimSpace(req.Filename)
	req.MimeType = strings.ToLower(strings.TrimSpace(req.MimeType))
	if req.Filename == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, ErrCodeInvalidRequest, "filename is required")
		return
	}
	if !allowedMIMETypes[req.MimeType] {
		auth.WriteJSONError(w, http.StatusUnsupportedMediaType, ErrCodeUnsupportedMIME, "unsupported attachment mime_type")
		return
	}
	if req.ContentBase64 == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, ErrCodeInvalidRequest, "content_base64 is required")
		return
	}

	decoded, err := base64.StdEncoding.DecodeString(req.ContentBase64)
	if err != nil || len(decoded) == 0 {
		auth.WriteJSONError(w, http.StatusBadRequest, ErrCodeInvalidRequest, "content_base64 must be valid non-empty base64")
		return
	}
	if int64(len(decoded)) > s.maxBytes {
		auth.WriteJSONError(w, http.StatusRequestEntityTooLarge, ErrCodePayloadTooLarge, "attachment exceeds maximum allowed size")
		return
	}

	now := s.now().UTC()
	docDigest := crypto.SHA256Hex(decoded)
	jobID := "ocr-" + crypto.SHA256Hex([]byte(fmt.Sprintf("%s|%s|%s|%d", principal.TenantID, req.Filename, docDigest, now.UnixNano())))[:16]

	extracted, fallbackUsed, errCode := s.dispatchOWN02(r.Context(), principal.TenantID, req, decoded, docDigest)
	confidence := clamp01(extracted.ConfidenceScore)
	tier := extracted.EngineTier
	if !validEngineTiers[tier] {
		tier = SelectEngineTier(confidence)
	}
	mdTable := extracted.MarkdownTables
	if mdTable == "" {
		mdTable = ExtractMarkdownTable(extracted.ExtractedText)
	}
	boxes := normalizeBoxes(extracted.BoundingBoxes)
	if len(boxes) == 0 && extracted.ExtractedText != "" {
		boxes = buildDeterministicBoxes(extracted.ExtractedText, confidence)
	}

	status := StatusCompleted
	if fallbackUsed {
		status = StatusDegraded
	}

	job := OCRJob{
		ID:                   jobID,
		TenantID:             principal.TenantID,
		ActorID:              principal.ActorID,
		IdempotencyKey:       idemKey,
		Filename:             req.Filename,
		MimeType:             req.MimeType,
		SizeBytes:            int64(len(decoded)),
		DocumentDigest:       docDigest,
		Status:               status,
		EngineTier:           tier,
		ConfidenceScore:      confidence,
		ExtractedText:        extracted.ExtractedText,
		MarkdownTables:       mdTable,
		BoundingBoxes:        boxes,
		ProviderCode:         ProviderCode,
		ContractRef:          ContractRef,
		CloudEventType:       CloudEventType,
		DegradedFallbackUsed: fallbackUsed,
		ErrorCode:            errCode,
		Version:              1,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	s.sealJob(&job)

	if err := s.saveJobWithEvent(job, "created", now); err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, ErrCodeInternal, "failed to persist OCR job")
		return
	}

	respBytes, err := json.Marshal(job)
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, ErrCodeInternal, "failed to encode response")
		return
	}

	if idemKey != "" {
		_ = s.idem.Save(principal.TenantID, idempotencyScope, idemKey, rawBody, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(respBytes)
}

func (s *Service) handleGet(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok || principal.TenantID == "" {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}

	jobID := extractJobID(r.URL.Path)
	if jobID != "" {
		job, found, err := s.getJob(principal.TenantID, jobID)
		if err != nil {
			auth.WriteJSONError(w, http.StatusInternalServerError, ErrCodeInternal, "failed to read OCR job")
			return
		}
		if !found || job.DeletedAt != nil {
			auth.WriteJSONError(w, http.StatusNotFound, ErrCodeNotFound, "OCR job not found")
			return
		}
		writeJSON(w, http.StatusOK, job)
		return
	}

	jobs, err := s.listJobs(principal.TenantID)
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, ErrCodeInternal, "failed to list OCR jobs")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"jobs":  jobs,
		"count": len(jobs),
	})
}

func (s *Service) handlePatch(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok || principal.TenantID == "" {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}

	jobID := extractJobID(r.URL.Path)
	if jobID == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, ErrCodeInvalidRequest, "job id is required in path")
		return
	}

	var req PatchRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, ErrCodeInvalidRequest, "invalid JSON payload")
		return
	}
	if req.Version < 1 {
		auth.WriteJSONError(w, http.StatusBadRequest, ErrCodeInvalidRequest, "version must be >= 1")
		return
	}
	if req.EngineTier != "" && !validEngineTiers[req.EngineTier] {
		auth.WriteJSONError(w, http.StatusBadRequest, ErrCodeInvalidRequest, "invalid engine_tier")
		return
	}

	var updated OCRJob
	var notFound bool
	var versionConflict bool
	now := s.now().UTC()

	err := s.db.Update(func(tx *bolt.Tx) error {
		jb := tx.Bucket(bucketJobs)
		eb := tx.Bucket(bucketEvents)
		key := jobKey(principal.TenantID, jobID)
		raw := jb.Get(key)
		if raw == nil {
			notFound = true
			return nil
		}
		if err := json.Unmarshal(raw, &updated); err != nil {
			return err
		}
		if updated.DeletedAt != nil {
			notFound = true
			return nil
		}
		if updated.Version != req.Version {
			versionConflict = true
			return nil
		}

		if req.ConfidenceScore != nil {
			updated.ConfidenceScore = clamp01(*req.ConfidenceScore)
			if req.EngineTier == "" {
				updated.EngineTier = SelectEngineTier(updated.ConfidenceScore)
			}
		}
		if req.EngineTier != "" {
			updated.EngineTier = req.EngineTier
		}
		if req.ExtractedText != nil {
			updated.ExtractedText = *req.ExtractedText
			updated.BoundingBoxes = buildDeterministicBoxes(updated.ExtractedText, updated.ConfidenceScore)
			if req.MarkdownTables == nil {
				updated.MarkdownTables = ExtractMarkdownTable(updated.ExtractedText)
			}
		}
		if req.MarkdownTables != nil {
			updated.MarkdownTables = *req.MarkdownTables
		}
		updated.Version++
		updated.UpdatedAt = now
		s.sealJob(&updated)

		encoded, err := json.Marshal(updated)
		if err != nil {
			return err
		}
		if err := jb.Put(key, encoded); err != nil {
			return err
		}
		return putEvent(eb, updated, "updated", now)
	})
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, ErrCodeInternal, "failed to update OCR job")
		return
	}
	if notFound {
		auth.WriteJSONError(w, http.StatusNotFound, ErrCodeNotFound, "OCR job not found")
		return
	}
	if versionConflict {
		auth.WriteJSONError(w, http.StatusConflict, ErrCodeVersionConflict, "optimistic lock version mismatch")
		return
	}

	writeJSON(w, http.StatusOK, updated)
}

func (s *Service) handleDelete(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok || principal.TenantID == "" {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}

	jobID := extractJobID(r.URL.Path)
	if jobID == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, ErrCodeInvalidRequest, "job id is required in path")
		return
	}

	var notFound bool
	var deleted OCRJob
	now := s.now().UTC()

	err := s.db.Update(func(tx *bolt.Tx) error {
		jb := tx.Bucket(bucketJobs)
		eb := tx.Bucket(bucketEvents)
		key := jobKey(principal.TenantID, jobID)
		raw := jb.Get(key)
		if raw == nil {
			notFound = true
			return nil
		}
		if err := json.Unmarshal(raw, &deleted); err != nil {
			return err
		}
		if deleted.DeletedAt != nil {
			notFound = true
			return nil
		}

		deleted.DeletedAt = &now
		deleted.UpdatedAt = now
		deleted.Version++
		s.sealJob(&deleted)

		encoded, err := json.Marshal(deleted)
		if err != nil {
			return err
		}
		if err := jb.Put(key, encoded); err != nil {
			return err
		}
		return putEvent(eb, deleted, "deleted", now)
	})
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, ErrCodeInternal, "failed to delete OCR job")
		return
	}
	if notFound {
		auth.WriteJSONError(w, http.StatusNotFound, ErrCodeNotFound, "OCR job not found")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"id":         deleted.ID,
		"deleted":    true,
		"deleted_at": deleted.DeletedAt,
		"version":    deleted.Version,
	})
}

func (s *Service) dispatchOWN02(ctx context.Context, tenantID string, req IngestRequest, decoded []byte, docDigest string) (own02Response, bool, string) {
	if s.isSafeProviderURL(s.providerURL) {
		payload, err := json.Marshal(own02Request{
			Filename:       req.Filename,
			MimeType:       req.MimeType,
			DocumentDigest: docDigest,
			ContentBase64:  req.ContentBase64,
			ContractRef:    ContractRef,
		})
		if err == nil {
			httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, s.providerURL, bytes.NewReader(payload))
			if err == nil {
				httpReq.Header.Set("Content-Type", "application/json")
				httpReq.Header.Set("X-Contract-Ref", ContractRef)
				resp, doErr := s.httpClient.Do(ctx, tenantID, httpReq)
				if doErr == nil && resp != nil {
					defer resp.Body.Close()
					if resp.StatusCode >= 200 && resp.StatusCode < 300 {
						var parsed own02Response
						if decErr := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&parsed); decErr == nil {
							parsed.ConfidenceScore = clamp01(parsed.ConfidenceScore)
							if !validEngineTiers[parsed.EngineTier] {
								parsed.EngineTier = SelectEngineTier(parsed.ConfidenceScore)
							}
							return parsed, false, ""
						}
					}
				}
			}
		}
	}

	// Deterministic local CPU fast-path degraded fallback.
	conf := 0.90
	if req.EstimatedConfidence != nil {
		conf = clamp01(*req.EstimatedConfidence)
	}
	text := strings.TrimSpace(req.TextHint)
	if text == "" {
		text = string(decoded)
		if len(text) > 512 {
			text = text[:512]
		}
	}
	return own02Response{
		ConfidenceScore: conf,
		EngineTier:      SelectEngineTier(conf),
		ExtractedText:   text,
		MarkdownTables:  ExtractMarkdownTable(text),
		BoundingBoxes:   normalizeBoxes(req.BoundingBoxes),
	}, true, ErrCodeProviderUnavailable
}

func (s *Service) isSafeProviderURL(raw string) bool {
	if raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" {
		return true
	}
	if scheme == "http" && s.allowLoopback {
		host := strings.ToLower(u.Hostname())
		return host == "127.0.0.1" || host == "localhost" || host == "::1"
	}
	return false
}

func (s *Service) sealJob(job *OCRJob) {
	canonical := fmt.Sprintf("%s|%s|%s|%s|%s|%d|%s|%s|%.6f|%d|%t|%s",
		job.ID,
		job.TenantID,
		job.ActorID,
		job.Filename,
		job.MimeType,
		job.SizeBytes,
		job.DocumentDigest,
		job.EngineTier,
		job.ConfidenceScore,
		job.Version,
		job.DegradedFallbackUsed,
		job.Status,
	)
	if job.DeletedAt != nil {
		canonical += "|" + job.DeletedAt.UTC().Format(time.RFC3339Nano)
	}
	job.AuditChecksum = crypto.SHA256Hex([]byte(canonical))
	if len(s.signingKey) > 0 {
		if sig, err := crypto.SignHMACSHA256(s.signingKey, []byte(job.AuditChecksum)); err == nil {
			job.HMACSignature = sig
		}
	}
}

func (s *Service) saveJobWithEvent(job OCRJob, action string, now time.Time) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		jb := tx.Bucket(bucketJobs)
		eb := tx.Bucket(bucketEvents)
		encoded, err := json.Marshal(job)
		if err != nil {
			return err
		}
		if err := jb.Put(jobKey(job.TenantID, job.ID), encoded); err != nil {
			return err
		}
		return putEvent(eb, job, action, now)
	})
}

func putEvent(eb *bolt.Bucket, job OCRJob, action string, now time.Time) error {
	evt := CloudEvent{
		SpecVersion: "1.0",
		ID:          crypto.SHA256Hex([]byte(fmt.Sprintf("%s|%s|%d|%d", job.ID, action, job.Version, now.UnixNano())))[:16],
		Source:      CanonicalRoute,
		Type:        CloudEventType,
		Time:        now,
		TenantID:    job.TenantID,
		Subject:     job.ID,
		Action:      action,
		Checksum:    job.AuditChecksum,
	}
	raw, err := json.Marshal(evt)
	if err != nil {
		return err
	}
	ek := []byte(fmt.Sprintf("%s:%s:%020d", job.TenantID, job.ID, now.UnixNano()))
	return eb.Put(ek, raw)
}

func (s *Service) getJob(tenantID, jobID string) (OCRJob, bool, error) {
	var job OCRJob
	var found bool
	err := s.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket(bucketJobs).Get(jobKey(tenantID, jobID))
		if raw == nil {
			return nil
		}
		found = true
		return json.Unmarshal(raw, &job)
	})
	return job, found, err
}

func (s *Service) listJobs(tenantID string) ([]OCRJob, error) {
	prefix := []byte(tenantID + ":")
	out := make([]OCRJob, 0)
	err := s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bucketJobs).Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var job OCRJob
			if err := json.Unmarshal(v, &job); err != nil {
				return err
			}
			if job.DeletedAt != nil {
				continue
			}
			out = append(out, job)
		}
		return nil
	})
	return out, err
}

func jobKey(tenantID, jobID string) []byte {
	return []byte(tenantID + ":" + jobID)
}

func extractJobID(path string) string {
	for _, base := range []string{CanonicalRoute + "/", AliasRoute + "/"} {
		if strings.HasPrefix(path, base) {
			return strings.Trim(strings.TrimPrefix(path, base), "/")
		}
	}
	return ""
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func normalizeBoxes(boxes []BoundingBox) []BoundingBox {
	if len(boxes) == 0 {
		return nil
	}
	out := make([]BoundingBox, 0, len(boxes))
	for _, b := range boxes {
		page := b.PageNumber
		if page < 1 {
			page = 1
		}
		out = append(out, BoundingBox{
			PageNumber: page,
			X:          clamp01(b.X),
			Y:          clamp01(b.Y),
			Width:      clamp01(b.Width),
			Height:     clamp01(b.Height),
			Text:       b.Text,
			Confidence: clamp01(b.Confidence),
		})
	}
	return out
}

func buildDeterministicBoxes(text string, confidence float64) []BoundingBox {
	words := strings.Fields(text)
	if len(words) == 0 {
		return nil
	}
	limit := len(words)
	if limit > 64 {
		limit = 64
	}
	out := make([]BoundingBox, 0, limit)
	const cols = 8
	w := 1.0 / float64(cols)
	rows := (limit + cols - 1) / cols
	h := 1.0 / float64(rows)
	for i := 0; i < limit; i++ {
		col := i % cols
		row := i / cols
		out = append(out, BoundingBox{
			PageNumber: 1,
			X:          float64(col) * w,
			Y:          float64(row) * h,
			Width:      w,
			Height:     h,
			Text:       words[i],
			Confidence: clamp01(confidence),
		})
	}
	return out
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
