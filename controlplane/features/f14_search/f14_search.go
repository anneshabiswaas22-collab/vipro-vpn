// Package f14search implements R28-F14: Hybrid Lexical+Vector Search Adapter
// (BM25 + int8-quantized cosine similarity + Reciprocal Rank Fusion k=60).
// Part of #2 (R28-F14), Refs #18.
package f14search

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	vcrypto "github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/resilienthttp"
	bolt "go.etcd.io/bbolt"
)

const (
	CanonicalRoute      = "/api/v2/vipro_vpn/r24-hybrid-lexical-vector-search-adapter"
	AliasRoute          = "/api/v2/vipro_vpn/search-adapter"
	CloudEventType      = "com.aether.r28.r24_hybrid_lexical_vector_search_adapter.v1"
	ProviderUnavailable = "OWN07_PROVIDER_UNAVAILABLE"
	DefaultRRFK         = 60.0
	DefaultBM25K1       = 1.2
	DefaultBM25B        = 0.75
	MaxQueryLimit       = 100
	MaxVectorDimensions = 256
	bucketDocs          = "f14_search_documents"
	bucketCheckpoints   = "f14_search_checkpoints"
	bucketOutbox        = "f14_search_outbox"
)

var (
	ErrNotFound        = errors.New("f14search: record not found")
	ErrVersionConflict = errors.New("f14search: optimistic lock version conflict")
	ErrDeletedRecord   = errors.New("f14search: deleted record cannot be resurrected")
	ErrValidation      = errors.New("f14search: validation error")
	ErrTenantViolation = errors.New("f14search: cross-tenant access denied")
)

// SearchDocument is persisted in bbolt with int8 quantized embedding.
type SearchDocument struct {
	DocID          string    `json:"doc_id"`
	TenantID       string    `json:"tenant_id"`
	IndexName      string    `json:"index_name"`
	Title          string    `json:"title"`
	Body           string    `json:"body"`
	EmbeddingInt8  []int8    `json:"embedding_int8"`
	EmbeddingScale float64   `json:"embedding_scale"`
	ContentSHA256  string    `json:"content_sha256"`
	Version        int64     `json:"version"`
	DeletedAt      *string   `json:"deleted_at,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// SyncCheckpoint tracks OWN-07 search synchronization state per tenant index.
type SyncCheckpoint struct {
	CheckpointID     string    `json:"checkpoint_id"`
	TenantID         string    `json:"tenant_id"`
	IndexName        string    `json:"index_name"`
	CursorToken      string    `json:"cursor_token"`
	IndexedDocCount  int       `json:"indexed_doc_count"`
	VectorDim        int       `json:"vector_dim"`
	QuantizationMode string    `json:"quantization_mode"`
	ChecksumSHA256   string    `json:"checksum_sha256"`
	ProviderStatus   string    `json:"provider_status"`
	Version          int64     `json:"version"`
	DeletedAt        *string   `json:"deleted_at,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// CloudEventRecord stores signed CloudEvents in the durable bbolt outbox.
type CloudEventRecord struct {
	ID            string    `json:"id"`
	Type          string    `json:"type"`
	TenantID      string    `json:"tenant_id"`
	Subject       string    `json:"subject"`
	PayloadSHA256 string    `json:"payload_sha256"`
	HMACSignature string    `json:"hmac_signature"`
	CreatedAt     time.Time `json:"created_at"`
}

// SearchHit represents a single fused hybrid search result.
type SearchHit struct {
	DocID       string  `json:"doc_id"`
	IndexName   string  `json:"index_name"`
	Title       string  `json:"title"`
	BM25Score   float64 `json:"bm25_score"`
	VectorScore float64 `json:"vector_score"`
	RRFScore    float64 `json:"rrf_score"`
	BM25Rank    int     `json:"bm25_rank"`
	VectorRank  int     `json:"vector_rank"`
}

// IndexDocumentRequest indexes or updates a document with float32/float64 embedding.
type IndexDocumentRequest struct {
	DocID           string    `json:"doc_id"`
	IndexName       string    `json:"index_name"`
	Title           string    `json:"title"`
	Body            string    `json:"body"`
	Embedding       []float64 `json:"embedding"`
	ExpectedVersion int64     `json:"expected_version,omitempty"`
}

// HybridQueryRequest runs lexical BM25 + int8 cosine + RRF k=60 search.
type HybridQueryRequest struct {
	IndexName      string    `json:"index_name"`
	QueryText      string    `json:"query_text"`
	QueryEmbedding []float64 `json:"query_embedding"`
	TopK           int       `json:"top_k"`
	RRFK           float64   `json:"rrf_k,omitempty"`
}

// HybridQueryResponse is returned by the hybrid query endpoint.
type HybridQueryResponse struct {
	IndexName      string      `json:"index_name"`
	Hits           []SearchHit `json:"hits"`
	TotalEvaluated int         `json:"total_evaluated"`
	ElapsedMs      float64     `json:"elapsed_ms"`
	Degraded       bool        `json:"degraded"`
	ProviderCode   string      `json:"provider_code,omitempty"`
}

// SyncTriggerRequest triggers an OWN-07 external search index checkpoint sync.
type SyncTriggerRequest struct {
	CheckpointID    string `json:"checkpoint_id"`
	IndexName       string `json:"index_name"`
	CursorToken     string `json:"cursor_token"`
	UpstreamURL     string `json:"upstream_url,omitempty"`
	ExpectedVersion int64  `json:"expected_version,omitempty"`
}

// QuantizeInt8 performs symmetric int8 quantization of a float vector.
func QuantizeInt8(vec []float64) ([]int8, float64) {
	if len(vec) == 0 {
		return nil, 1.0
	}
	maxAbs := 0.0
	for _, v := range vec {
		if a := math.Abs(v); a > maxAbs {
			maxAbs = a
		}
	}
	if maxAbs == 0 {
		out := make([]int8, len(vec))
		return out, 1.0
	}
	scale := maxAbs / 127.0
	out := make([]int8, len(vec))
	for i, v := range vec {
		q := math.Round(v / scale)
		if q > 127 {
			q = 127
		} else if q < -127 {
			q = -127
		}
		out[i] = int8(q)
	}
	return out, scale
}

// CosineInt8 computes cosine similarity between two int8-quantized vectors.
func CosineInt8(a, b []int8) float64 {
	if len(a) == 0 || len(a) != len(b) {
		return 0
	}
	var dot, normA, normB float64
	for i := range a {
		fa := float64(a[i])
		fb := float64(b[i])
		dot += fa * fb
		normA += fa * fa
		normB += fb * fb
	}
	if normA == 0 || normB == 0 {
		return 0
	}
	return dot / (math.Sqrt(normA) * math.Sqrt(normB))
}

// Tokenize normalizes text into lowercase alphanumeric terms for BM25.
func Tokenize(text string) []string {
	var tokens []string
	var cur strings.Builder
	for _, r := range strings.ToLower(text) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			cur.WriteRune(r)
		} else if cur.Len() > 0 {
			tokens = append(tokens, cur.String())
			cur.Reset()
		}
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

// ComputeHybridRRF scores active documents using BM25 + int8 cosine and merges via RRF.
func ComputeHybridRRF(docs []SearchDocument, queryText string, queryVec []float64, topK int, rrfK float64) []SearchHit {
	if len(docs) == 0 {
		return []SearchHit{}
	}
	if topK <= 0 || topK > MaxQueryLimit {
		topK = 10
	}
	if rrfK <= 0 {
		rrfK = DefaultRRFK
	}

	qTokens := Tokenize(queryText)
	qInt8, _ := QuantizeInt8(queryVec)

	// Precompute document token stats for BM25
	n := float64(len(docs))
	docTokens := make([][]string, len(docs))
	df := make(map[string]int)
	totalLen := 0
	for i, d := range docs {
		toks := Tokenize(d.Title + " " + d.Body)
		docTokens[i] = toks
		totalLen += len(toks)
		seen := make(map[string]struct{}, len(toks))
		for _, t := range toks {
			if _, ok := seen[t]; !ok {
				seen[t] = struct{}{}
				df[t]++
			}
		}
	}
	avgDL := float64(totalLen) / n
	if avgDL == 0 {
		avgDL = 1.0
	}

	type scored struct {
		idx        int
		bm25       float64
		vector     float64
		bm25Rank   int
		vectorRank int
		rrf        float64
	}
	items := make([]scored, len(docs))
	for i, d := range docs {
		tf := make(map[string]int)
		for _, t := range docTokens[i] {
			tf[t]++
		}
		dl := float64(len(docTokens[i]))
		bm25 := 0.0
		for _, qt := range qTokens {
			freq := float64(tf[qt])
			if freq == 0 {
				continue
			}
			docFreq := float64(df[qt])
			idf := math.Log(1.0 + (n-docFreq+0.5)/(docFreq+0.5))
			denom := freq + DefaultBM25K1*(1.0-DefaultBM25B+DefaultBM25B*(dl/avgDL))
			bm25 += idf * ((freq * (DefaultBM25K1 + 1.0)) / denom)
		}
		vecScore := 0.0
		if len(qInt8) > 0 && len(d.EmbeddingInt8) == len(qInt8) {
			vecScore = CosineInt8(qInt8, d.EmbeddingInt8)
		}
		items[i] = scored{idx: i, bm25: bm25, vector: vecScore}
	}

	// Assign BM25 ranks (1-based)
	bm25Order := make([]int, len(items))
	for i := range items {
		bm25Order[i] = i
	}
	sort.SliceStable(bm25Order, func(a, b int) bool {
		ia, ib := bm25Order[a], bm25Order[b]
		if items[ia].bm25 != items[ib].bm25 {
			return items[ia].bm25 > items[ib].bm25
		}
		return docs[items[ia].idx].DocID < docs[items[ib].idx].DocID
	})
	for rank, idx := range bm25Order {
		items[idx].bm25Rank = rank + 1
	}

	// Assign Vector ranks (1-based)
	vecOrder := make([]int, len(items))
	for i := range items {
		vecOrder[i] = i
	}
	sort.SliceStable(vecOrder, func(a, b int) bool {
		ia, ib := vecOrder[a], vecOrder[b]
		if items[ia].vector != items[ib].vector {
			return items[ia].vector > items[ib].vector
		}
		return docs[items[ia].idx].DocID < docs[items[ib].idx].DocID
	})
	for rank, idx := range vecOrder {
		items[idx].vectorRank = rank + 1
	}

	// Reciprocal Rank Fusion
	for i := range items {
		items[i].rrf = (1.0 / (rrfK + float64(items[i].bm25Rank))) + (1.0 / (rrfK + float64(items[i].vectorRank)))
	}

	sort.SliceStable(items, func(a, b int) bool {
		if items[a].rrf != items[b].rrf {
			return items[a].rrf > items[b].rrf
		}
		return docs[items[a].idx].DocID < docs[items[b].idx].DocID
	})

	if topK > len(items) {
		topK = len(items)
	}
	hits := make([]SearchHit, 0, topK)
	for i := 0; i < topK; i++ {
		it := items[i]
		d := docs[it.idx]
		hits = append(hits, SearchHit{
			DocID:       d.DocID,
			IndexName:   d.IndexName,
			Title:       d.Title,
			BM25Score:   math.Round(it.bm25*1e6) / 1e6,
			VectorScore: math.Round(it.vector*1e6) / 1e6,
			RRFScore:    math.Round(it.rrf*1e6) / 1e6,
			BM25Rank:    it.bm25Rank,
			VectorRank:  it.vectorRank,
		})
	}
	return hits
}

// Repository manages ACID bbolt storage for R28-F14.
type Repository struct {
	db      *bolt.DB
	hmacKey []byte
}

// NewRepository initializes buckets and derives a dedicated HMAC key.
func NewRepository(db *bolt.DB, masterSecret []byte) (*Repository, error) {
	if db == nil {
		return nil, errors.New("f14search: nil bbolt db")
	}
	key, err := vcrypto.DerivePurposeKey(masterSecret, "vipro-vpn:f14:cloudevents-outbox")
	if err != nil {
		return nil, err
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range []string{bucketDocs, bucketCheckpoints, bucketOutbox} {
			if _, e := tx.CreateBucketIfNotExists([]byte(b)); e != nil {
				return e
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &Repository{db: db, hmacKey: key}, nil
}

func docKey(tenantID, docID string) []byte {
	return []byte(tenantID + "::" + docID)
}

func checkpointKey(tenantID, checkpointID string) []byte {
	return []byte(tenantID + "::" + checkpointID)
}

func (r *Repository) appendOutboxTx(tx *bolt.Tx, tenantID, subject string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	hash := vcrypto.SHA256Hex(raw)
	sig, err := vcrypto.SignHMACSHA256(r.hmacKey, raw)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	rec := CloudEventRecord{
		ID:            fmt.Sprintf("ce-f14-%d-%s", now.UnixNano(), hash[:12]),
		Type:          CloudEventType,
		TenantID:      tenantID,
		Subject:       subject,
		PayloadSHA256: hash,
		HMACSignature: sig,
		CreatedAt:     now,
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return tx.Bucket([]byte(bucketOutbox)).Put([]byte(tenantID+"::"+rec.ID), b)
}

// UpsertDocument stores or updates a quantized search document with optimistic locking and non-resurrection.
func (r *Repository) UpsertDocument(tenantID string, req IndexDocumentRequest) (SearchDocument, error) {
	if strings.TrimSpace(req.DocID) == "" || strings.TrimSpace(req.IndexName) == "" || strings.TrimSpace(req.Title) == "" {
		return SearchDocument{}, fmt.Errorf("%w: doc_id, index_name, and title are required", ErrValidation)
	}
	if len(req.Embedding) > MaxVectorDimensions {
		return SearchDocument{}, fmt.Errorf("%w: embedding exceeds %d dimensions", ErrValidation, MaxVectorDimensions)
	}

	qVec, scale := QuantizeInt8(req.Embedding)
	contentHash := vcrypto.SHA256Hex([]byte(req.IndexName + "|" + req.Title + "|" + req.Body))
	now := time.Now().UTC()

	var result SearchDocument
	err := r.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketDocs))
		k := docKey(tenantID, req.DocID)
		if existing := b.Get(k); existing != nil {
			var cur SearchDocument
			if err := json.Unmarshal(existing, &cur); err != nil {
				return err
			}
			if cur.DeletedAt != nil {
				return ErrDeletedRecord
			}
			if req.ExpectedVersion > 0 && cur.Version != req.ExpectedVersion {
				return ErrVersionConflict
			}
			cur.IndexName = req.IndexName
			cur.Title = req.Title
			cur.Body = req.Body
			cur.EmbeddingInt8 = qVec
			cur.EmbeddingScale = scale
			cur.ContentSHA256 = contentHash
			cur.Version++
			cur.UpdatedAt = now
			result = cur
		} else {
			if req.ExpectedVersion > 0 {
				return ErrVersionConflict
			}
			result = SearchDocument{
				DocID:          req.DocID,
				TenantID:       tenantID,
				IndexName:      req.IndexName,
				Title:          req.Title,
				Body:           req.Body,
				EmbeddingInt8:  qVec,
				EmbeddingScale: scale,
				ContentSHA256:  contentHash,
				Version:        1,
				CreatedAt:      now,
				UpdatedAt:      now,
			}
		}
		raw, err := json.Marshal(result)
		if err != nil {
			return err
		}
		if err := b.Put(k, raw); err != nil {
			return err
		}
		return r.appendOutboxTx(tx, tenantID, "document:"+result.DocID, result)
	})
	return result, err
}

// SoftDeleteDocument tombstones a document so it can never be resurrected or returned in queries.
func (r *Repository) SoftDeleteDocument(tenantID, docID string) error {
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	return r.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketDocs))
		k := docKey(tenantID, docID)
		existing := b.Get(k)
		if existing == nil {
			return ErrNotFound
		}
		var cur SearchDocument
		if err := json.Unmarshal(existing, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return ErrNotFound
		}
		cur.DeletedAt = &nowStr
		cur.Version++
		cur.UpdatedAt = time.Now().UTC()
		raw, err := json.Marshal(cur)
		if err != nil {
			return err
		}
		if err := b.Put(k, raw); err != nil {
			return err
		}
		return r.appendOutboxTx(tx, tenantID, "document_deleted:"+docID, cur)
	})
}

// ListActiveDocuments returns non-deleted documents for a tenant and optional index filter.
func (r *Repository) ListActiveDocuments(tenantID, indexName string) ([]SearchDocument, error) {
	prefix := []byte(tenantID + "::")
	var out []SearchDocument
	err := r.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket([]byte(bucketDocs)).Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var doc SearchDocument
			if err := json.Unmarshal(v, &doc); err != nil {
				return err
			}
			if doc.DeletedAt != nil {
				continue
			}
			if indexName != "" && doc.IndexName != indexName {
				continue
			}
			out = append(out, doc)
		}
		return nil
	})
	return out, err
}

// SaveCheckpoint persists or updates a sync checkpoint with optimistic locking and non-resurrection.
func (r *Repository) SaveCheckpoint(tenantID string, cp SyncCheckpoint, expectedVersion int64) (SyncCheckpoint, error) {
	now := time.Now().UTC()
	var result SyncCheckpoint
	err := r.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketCheckpoints))
		k := checkpointKey(tenantID, cp.CheckpointID)
		if existing := b.Get(k); existing != nil {
			var cur SyncCheckpoint
			if err := json.Unmarshal(existing, &cur); err != nil {
				return err
			}
			if cur.DeletedAt != nil {
				return ErrDeletedRecord
			}
			if expectedVersion > 0 && cur.Version != expectedVersion {
				return ErrVersionConflict
			}
			cur.CursorToken = cp.CursorToken
			cur.IndexedDocCount = cp.IndexedDocCount
			cur.VectorDim = cp.VectorDim
			cur.ChecksumSHA256 = cp.ChecksumSHA256
			cur.ProviderStatus = cp.ProviderStatus
			cur.Version++
			cur.UpdatedAt = now
			result = cur
		} else {
			if expectedVersion > 0 {
				return ErrVersionConflict
			}
			cp.TenantID = tenantID
			cp.QuantizationMode = "int8_symmetric"
			cp.Version = 1
			cp.CreatedAt = now
			cp.UpdatedAt = now
			result = cp
		}
		raw, err := json.Marshal(result)
		if err != nil {
			return err
		}
		if err := b.Put(k, raw); err != nil {
			return err
		}
		return r.appendOutboxTx(tx, tenantID, "checkpoint:"+result.CheckpointID, result)
	})
	return result, err
}

// ListCheckpoints returns active checkpoints for a tenant.
func (r *Repository) ListCheckpoints(tenantID string) ([]SyncCheckpoint, error) {
	prefix := []byte(tenantID + "::")
	var out []SyncCheckpoint
	err := r.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket([]byte(bucketCheckpoints)).Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var cp SyncCheckpoint
			if err := json.Unmarshal(v, &cp); err != nil {
				return err
			}
			if cp.DeletedAt == nil {
				out = append(out, cp)
			}
		}
		return nil
	})
	return out, err
}

// OutboxCount returns the number of signed CloudEvents persisted for a tenant.
func (r *Repository) OutboxCount(tenantID string) (int, error) {
	prefix := []byte(tenantID + "::")
	count := 0
	err := r.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket([]byte(bucketOutbox)).Cursor()
		for k, _ := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, _ = c.Next() {
			count++
		}
		return nil
	})
	return count, err
}

// Service coordinates R28-F14 hybrid search and OWN-07 external provider sync.
type Service struct {
	repo       *Repository
	httpClient *resilienthttp.Client
}

// NewService constructs a Service with a resilient OWN-07 HTTP client.
func NewService(repo *Repository, httpClient *resilienthttp.Client) *Service {
	if httpClient == nil {
		httpClient = resilienthttp.NewClient(resilienthttp.Config{
			ProviderCode:   ProviderUnavailable,
			ConnectTimeout: 2 * time.Second,
			RequestTimeout: 5 * time.Second,
			MaxRetries:     2,
			FailureLimit:   3,
			Window:         30 * time.Second,
			BaseBackoff:    50 * time.Millisecond,
		})
	}
	return &Service{repo: repo, httpClient: httpClient}
}

// Query executes hybrid BM25 + int8 cosine + RRF k=60 search scoped strictly to tenantID.
func (s *Service) Query(tenantID string, req HybridQueryRequest) (HybridQueryResponse, error) {
	if strings.TrimSpace(req.IndexName) == "" {
		return HybridQueryResponse{}, fmt.Errorf("%w: index_name is required", ErrValidation)
	}
	if strings.TrimSpace(req.QueryText) == "" && len(req.QueryEmbedding) == 0 {
		return HybridQueryResponse{}, fmt.Errorf("%w: query_text or query_embedding is required", ErrValidation)
	}
	start := time.Now()
	docs, err := s.repo.ListActiveDocuments(tenantID, req.IndexName)
	if err != nil {
		return HybridQueryResponse{}, err
	}
	hits := ComputeHybridRRF(docs, req.QueryText, req.QueryEmbedding, req.TopK, req.RRFK)
	elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0
	return HybridQueryResponse{
		IndexName:      req.IndexName,
		Hits:           hits,
		TotalEvaluated: len(docs),
		ElapsedMs:      math.Round(elapsedMs*1000) / 1000,
		Degraded:       false,
	}, nil
}

// SyncCheckpoint runs an OWN-07 sync checkpoint, degrading gracefully when OWN-07 is unavailable.
func (s *Service) SyncCheckpoint(ctx context.Context, tenantID string, req SyncTriggerRequest) (SyncCheckpoint, bool, error) {
	if strings.TrimSpace(req.CheckpointID) == "" || strings.TrimSpace(req.IndexName) == "" || strings.TrimSpace(req.CursorToken) == "" {
		return SyncCheckpoint{}, false, fmt.Errorf("%w: checkpoint_id, index_name, and cursor_token are required", ErrValidation)
	}
	docs, err := s.repo.ListActiveDocuments(tenantID, req.IndexName)
	if err != nil {
		return SyncCheckpoint{}, false, err
	}
	vectorDim := 0
	var hashBuilder strings.Builder
	for _, d := range docs {
		if vectorDim == 0 {
			vectorDim = len(d.EmbeddingInt8)
		}
		hashBuilder.WriteString(d.DocID)
		hashBuilder.WriteString(":")
		hashBuilder.WriteString(d.ContentSHA256)
		hashBuilder.WriteString(";")
	}
	checksum := vcrypto.SHA256Hex([]byte(hashBuilder.String()))

	providerStatus := "HEALTHY"
	degraded := false
	if strings.TrimSpace(req.UpstreamURL) != "" {
		payload, _ := json.Marshal(map[string]any{
			"tenant_id":     tenantID,
			"index_name":    req.IndexName,
			"cursor_token":  req.CursorToken,
			"checksum":      checksum,
			"indexed_count": len(docs),
		})
		httpReq, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, req.UpstreamURL, bytes.NewReader(payload))
		if reqErr != nil {
			return SyncCheckpoint{}, false, fmt.Errorf("%w: invalid upstream_url", ErrValidation)
		}
		httpReq.Header.Set("Content-Type", "application/json")
		resp, callErr := s.httpClient.Do(ctx, tenantID, httpReq)
		if callErr != nil || (resp != nil && resp.StatusCode >= 500) {
			providerStatus = ProviderUnavailable
			degraded = true
		}
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
	}

	saved, err := s.repo.SaveCheckpoint(tenantID, SyncCheckpoint{
		CheckpointID:    req.CheckpointID,
		IndexName:       req.IndexName,
		CursorToken:     req.CursorToken,
		IndexedDocCount: len(docs),
		VectorDim:       vectorDim,
		ChecksumSHA256:  checksum,
		ProviderStatus:  providerStatus,
	}, req.ExpectedVersion)
	return saved, degraded, err
}

// Handler wires HTTP routes with auth, rate limiting, and DB-backed idempotency.
type Handler struct {
	svc     *Service
	guard   *auth.Guard
	idem    *idempotency.Store
	limiter *ratelimit.Limiter
}

// NewHandler creates the HTTP handler for R28-F14.
func NewHandler(svc *Service, guard *auth.Guard, idem *idempotency.Store, limiter *ratelimit.Limiter) *Handler {
	return &Handler{svc: svc, guard: guard, idem: idem, limiter: limiter}
}

// RegisterRoutes mounts canonical and alias endpoints on mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	for _, base := range []string{CanonicalRoute, AliasRoute} {
		mux.Handle(base+"/documents", h.guard.Middleware([]string{"operator", "admin"}, http.HandlerFunc(h.handleDocuments)))
		mux.Handle(base+"/documents/", h.guard.Middleware([]string{"operator", "admin"}, http.HandlerFunc(h.handleDocumentByID)))
		mux.Handle(base+"/query", h.guard.Middleware([]string{"viewer", "operator", "admin"}, http.HandlerFunc(h.handleQuery)))
		mux.Handle(base+"/checkpoints", h.guard.Middleware([]string{"viewer", "operator", "admin"}, http.HandlerFunc(h.handleCheckpoints)))
		mux.Handle(base+"/sync", h.guard.Middleware([]string{"operator", "admin"}, http.HandlerFunc(h.handleSync)))
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) []byte {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	raw, _ := json.Marshal(payload)
	_, _ = w.Write(raw)
	return raw
}

func (h *Handler) checkRateLimit(w http.ResponseWriter, tenantID string) bool {
	if h.limiter == nil {
		return true
	}
	ok, retryAfter := h.limiter.Allow(tenantID)
	if !ok {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", int(math.Ceil(retryAfter.Seconds()))))
		auth.WriteJSONError(w, http.StatusTooManyRequests, "RATE_LIMITED", "tenant rate limit exceeded")
		return false
	}
	return true
}

func (h *Handler) handleDocuments(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}
	if !h.checkRateLimit(w, p.TenantID) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		indexName := r.URL.Query().Get("index_name")
		docs, err := h.svc.repo.ListActiveDocuments(p.TenantID, indexName)
		if err != nil {
			auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to list documents")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"documents": docs, "count": len(docs)})
	case http.MethodPost:
		var raw bytes.Buffer
		if _, err := raw.ReadFrom(http.MaxBytesReader(w, r.Body, 1<<20)); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", "request body unreadable")
			return
		}
		idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
		if idemKey != "" && h.idem != nil {
			rec, found, err := h.idem.Lookup(p.TenantID, "f14:documents", idemKey, raw.Bytes())
			if errors.Is(err, idempotency.ErrConflict) {
				auth.WriteJSONError(w, http.StatusConflict, "IDEMPOTENCY_CONFLICT", "idempotency key reused with different payload")
				return
			}
			if found {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("X-Idempotency-Replayed", "true")
				w.WriteHeader(rec.StatusCode)
				_, _ = w.Write(rec.ResponseBody)
				return
			}
		}
		var req IndexDocumentRequest
		if err := json.Unmarshal(raw.Bytes(), &req); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
			return
		}
		doc, err := h.svc.repo.UpsertDocument(p.TenantID, req)
		if err != nil {
			switch {
			case errors.Is(err, ErrValidation):
				auth.WriteJSONError(w, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
			case errors.Is(err, ErrVersionConflict), errors.Is(err, ErrDeletedRecord):
				auth.WriteJSONError(w, http.StatusConflict, "STATE_CONFLICT", err.Error())
			default:
				auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to store document")
			}
			return
		}
		respBytes := writeJSON(w, http.StatusCreated, doc)
		if idemKey != "" && h.idem != nil {
			_ = h.idem.Save(p.TenantID, "f14:documents", idemKey, raw.Bytes(), http.StatusCreated, respBytes, idempotency.DefaultTTL)
		}
	default:
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
	}
}

func (h *Handler) handleDocumentByID(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}
	if !h.checkRateLimit(w, p.TenantID) {
		return
	}
	if r.Method != http.MethodDelete {
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		return
	}
	parts := strings.Split(strings.TrimSuffix(r.URL.Path, "/"), "/")
	docID := parts[len(parts)-1]
	if docID == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_ID", "doc_id required")
		return
	}
	if err := h.svc.repo.SoftDeleteDocument(p.TenantID, docID); err != nil {
		if errors.Is(err, ErrNotFound) {
			auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "document not found")
			return
		}
		auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to delete document")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "doc_id": docID})
}

func (h *Handler) handleQuery(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}
	if !h.checkRateLimit(w, p.TenantID) {
		return
	}
	if r.Method != http.MethodPost {
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		return
	}
	var req HybridQueryRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512<<10)).Decode(&req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed query payload")
		return
	}
	resp, err := h.svc.Query(p.TenantID, req)
	if err != nil {
		if errors.Is(err, ErrValidation) {
			auth.WriteJSONError(w, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusInternalServerError, "QUERY_ERROR", "hybrid query failed")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleCheckpoints(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}
	if !h.checkRateLimit(w, p.TenantID) {
		return
	}
	if r.Method != http.MethodGet {
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		return
	}
	cps, err := h.svc.repo.ListCheckpoints(p.TenantID)
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to list checkpoints")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"checkpoints": cps, "count": len(cps)})
}

func (h *Handler) handleSync(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}
	if !h.checkRateLimit(w, p.TenantID) {
		return
	}
	if r.Method != http.MethodPost {
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		return
	}
	var req SyncTriggerRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512<<10)).Decode(&req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed sync payload")
		return
	}
	cp, degraded, err := h.svc.SyncCheckpoint(r.Context(), p.TenantID, req)
	if err != nil {
		switch {
		case errors.Is(err, ErrValidation):
			auth.WriteJSONError(w, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
		case errors.Is(err, ErrVersionConflict), errors.Is(err, ErrDeletedRecord):
			auth.WriteJSONError(w, http.StatusConflict, "STATE_CONFLICT", err.Error())
		default:
			auth.WriteJSONError(w, http.StatusInternalServerError, "SYNC_ERROR", "sync failed")
		}
		return
	}
	status := http.StatusOK
	if degraded {
		status = http.StatusAccepted
	}
	writeJSON(w, status, map[string]any{
		"checkpoint":    cp,
		"degraded":      degraded,
		"provider_code": cp.ProviderStatus,
	})
}
