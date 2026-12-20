package f28_lightrag_graph

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/resilienthttp"
	bolt "go.etcd.io/bbolt"
)

const (
	CanonicalRoute = "/api/v2/vipro_vpn/r42-lightrag-multi-hop-context-enrichment"
	AliasRoute     = "/api/v2/ai/graph-rag"
	CloudEventType = "com.aether.r28.r42_lightrag_multi_hop_context_enrichment.v1"
	ProviderCode   = "OWN08"

	bucketEntities = "f28_graph_entities"
	idemScope      = "f28_lightrag_graph"
)

// GraphEdge connects two tenant-scoped entities in the LightRAG knowledge graph.
type GraphEdge struct {
	TargetEntityID string  `json:"target_entity_id"`
	Relation       string  `json:"relation"`
	Weight         float64 `json:"weight"`
}

// GraphEntity is a persisted LightRAG node with incremental edges and SHA-256 audit checksum.
type GraphEntity struct {
	ID                   string      `json:"id"`
	TenantID             string      `json:"tenant_id"`
	ActorID              string      `json:"actor_id"`
	IdempotencyKey       string      `json:"idempotency_key"`
	EntityName           string      `json:"entity_name"`
	EntityType           string      `json:"entity_type"`
	Summary              string      `json:"summary"`
	Edges                []GraphEdge `json:"edges"`
	SyncStatus           string      `json:"sync_status"`
	DegradedFallbackUsed bool        `json:"degraded_fallback_used"`
	ProviderStatus       string      `json:"provider_status"`
	CloudEventType       string      `json:"cloud_event_type"`
	Version              int64       `json:"version"`
	AuditChecksum        string      `json:"audit_checksum"`
	CreatedAt            string      `json:"created_at"`
	UpdatedAt            string      `json:"updated_at"`
	DeletedAt            string      `json:"deleted_at,omitempty"`
}

type createRequest struct {
	EntityName string      `json:"entity_name"`
	EntityType string      `json:"entity_type"`
	Summary    string      `json:"summary"`
	Edges      []GraphEdge `json:"edges"`
}

type updateRequest struct {
	ID      string      `json:"id"`
	Version int64       `json:"version"`
	Summary string      `json:"summary,omitempty"`
	Edges   []GraphEdge `json:"edges,omitempty"`
}

// Config configures the R28-F28 service.
type Config struct {
	DB              *bolt.DB
	Guard           *auth.Guard
	OWN08Endpoint   string
	AllowLoopback   bool
	RateLimitPerSec float64
	RateLimitBurst  int
}

// Service implements R28-F28 LightRAG incremental entity/edge extraction and 2-hop hybrid graph query.
type Service struct {
	db          *bolt.DB
	guard       *auth.Guard
	idem        *idempotency.Store
	limiter     *ratelimit.Limiter
	own08Client *resilienthttp.Client
	own08URL    string
}

func NewService(cfg Config) (*Service, error) {
	if cfg.DB == nil || cfg.Guard == nil {
		return nil, errors.New("f28: db and auth guard are required")
	}
	idem, err := idempotency.NewStore(cfg.DB)
	if err != nil {
		return nil, fmt.Errorf("f28: init idempotency: %w", err)
	}
	err = cfg.DB.Update(func(tx *bolt.Tx) error {
		_, berr := tx.CreateBucketIfNotExists([]byte(bucketEntities))
		return berr
	})
	if err != nil {
		return nil, fmt.Errorf("f28: init bucket: %w", err)
	}
	rate := cfg.RateLimitPerSec
	if rate <= 0 {
		rate = 25
	}
	burst := cfg.RateLimitBurst
	if burst <= 0 {
		burst = 50
	}
	client := resilienthttp.NewClient(resilienthttp.Config{
		ProviderCode:         ProviderCode,
		ConnectTimeout:       1500 * time.Millisecond,
		RequestTimeout:       5 * time.Second,
		MaxRetries:           3,
		FailureLimit:         5,
		Window:               30 * time.Second,
		BaseBackoff:          40 * time.Millisecond,
		AllowLoopbackForTest: cfg.AllowLoopback,
	})
	return &Service{
		db:          cfg.DB,
		guard:       cfg.Guard,
		idem:        idem,
		limiter:     ratelimit.NewLimiter(rate, burst),
		own08Client: client,
		own08URL:    strings.TrimSpace(cfg.OWN08Endpoint),
	}, nil
}

func (s *Service) RegisterRoutes(mux *http.ServeMux) {
	handler := s.guard.Middleware([]string{"admin", "operator", "analyst"}, http.HandlerFunc(s.handle))
	mux.Handle(CanonicalRoute, handler)
	mux.Handle(AliasRoute, handler)
}

func (s *Service) handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}
	allowed, retryAfter := s.limiter.Allow(p.TenantID)
	if !allowed {
		secs := int(retryAfter.Seconds())
		if secs < 1 {
			secs = 1
		}
		w.Header().Set("Retry-After", fmt.Sprintf("%d", secs))
		auth.WriteJSONError(w, http.StatusTooManyRequests, "RATE_LIMITED", "tenant rate limit exceeded")
		return
	}

	switch r.Method {
	case http.MethodPost:
		s.handleCreate(w, r, p)
	case http.MethodGet:
		s.handleGet(w, r, p)
	case http.MethodPatch:
		s.handlePatch(w, r, p)
	case http.MethodDelete:
		s.handleDelete(w, r, p)
	default:
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
	}
}

func (s *Service) handleCreate(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", "failed to read body")
		return
	}
	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idemKey == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "MISSING_IDEMPOTENCY_KEY", "Idempotency-Key header is required")
		return
	}
	if rec, found, err := s.idem.Lookup(p.TenantID, idemScope, idemKey, bodyBytes); err != nil {
		auth.WriteJSONError(w, http.StatusConflict, "IDEMPOTENCY_CONFLICT", "idempotency key reused with different payload")
		return
	} else if found {
		w.Header().Set("X-Idempotent-Replay", "true")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(rec.StatusCode)
		_, _ = w.Write(rec.ResponseBody)
		return
	}

	var req createRequest
	if err := json.Unmarshal(bodyBytes, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	req.EntityName = strings.TrimSpace(req.EntityName)
	req.EntityType = strings.TrimSpace(req.EntityType)
	if req.EntityName == "" || req.EntityType == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "MISSING_FIELDS", "entity_name and entity_type are required")
		return
	}
	for _, edge := range req.Edges {
		if strings.TrimSpace(edge.TargetEntityID) == "" || strings.TrimSpace(edge.Relation) == "" || edge.Weight < 0 || edge.Weight > 1 {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_EDGE", "edge requires target_entity_id, relation, and weight in [0,1]")
			return
		}
	}

	syncStatus, degraded, providerStatus := s.syncToOWN08(r.Context(), p.TenantID, req)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	id := "ent-" + crypto.SHA256Hex([]byte(p.TenantID + "|" + idemKey + "|" + req.EntityName))[:16]
	edges := req.Edges
	if edges == nil {
		edges = []GraphEdge{}
	}

	ent := GraphEntity{
		ID:                   id,
		TenantID:             p.TenantID,
		ActorID:              p.ActorID,
		IdempotencyKey:       idemKey,
		EntityName:           req.EntityName,
		EntityType:           req.EntityType,
		Summary:              strings.TrimSpace(req.Summary),
		Edges:                edges,
		SyncStatus:           syncStatus,
		DegradedFallbackUsed: degraded,
		ProviderStatus:       providerStatus,
		CloudEventType:       CloudEventType,
		Version:              1,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	ent.AuditChecksum = computeEntityChecksum(ent)

	err = s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketEntities))
		key := entityKey(p.TenantID, ent.ID)
		if existingRaw := b.Get(key); existingRaw != nil {
			var existing GraphEntity
			if uerr := json.Unmarshal(existingRaw, &existing); uerr == nil && existing.DeletedAt != "" {
				return errors.New("soft-deleted entity cannot be resurrected")
			}
		}
		raw, merr := json.Marshal(ent)
		if merr != nil {
			return merr
		}
		return b.Put(key, raw)
	})
	if err != nil {
		if strings.Contains(err.Error(), "resurrected") {
			auth.WriteJSONError(w, http.StatusConflict, "DELETED_CONFLICT", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to persist graph entity")
		return
	}

	respBytes, _ := json.Marshal(ent)
	_ = s.idem.Save(p.TenantID, idemScope, idemKey, bodyBytes, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(respBytes)
}

func (s *Service) handleGet(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	if q := strings.TrimSpace(r.URL.Query().Get("query")); q != "" {
		results := s.multiHopSearch(p.TenantID, q, 2)
		writeJSON(w, http.StatusOK, map[string]any{
			"query":     q,
			"hop_depth": 2,
			"results":   results,
			"count":     len(results),
		})
		return
	}

	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id != "" {
		var ent GraphEntity
		found := false
		_ = s.db.View(func(tx *bolt.Tx) error {
			raw := tx.Bucket([]byte(bucketEntities)).Get(entityKey(p.TenantID, id))
			if raw != nil {
				if err := json.Unmarshal(raw, &ent); err == nil && ent.DeletedAt == "" {
					found = true
				}
			}
			return nil
		})
		if !found {
			auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "graph entity not found")
			return
		}
		writeJSON(w, http.StatusOK, ent)
		return
	}

	items := s.listActive(p.TenantID)
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "count": len(items)})
}

func (s *Service) handlePatch(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	var req updateRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	if strings.TrimSpace(req.ID) == "" || req.Version <= 0 {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "id and positive version are required")
		return
	}

	var updated GraphEntity
	var statusErr int
	var errCode, errMsg string
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketEntities))
		key := entityKey(p.TenantID, req.ID)
		raw := b.Get(key)
		if raw == nil {
			statusErr, errCode, errMsg = http.StatusNotFound, "NOT_FOUND", "graph entity not found"
			return errors.New(errMsg)
		}
		var ent GraphEntity
		if err := json.Unmarshal(raw, &ent); err != nil {
			return err
		}
		if ent.DeletedAt != "" {
			statusErr, errCode, errMsg = http.StatusConflict, "DELETED_CONFLICT", "cannot update soft-deleted entity"
			return errors.New(errMsg)
		}
		if ent.Version != req.Version {
			statusErr, errCode, errMsg = http.StatusConflict, "VERSION_CONFLICT", "optimistic lock version mismatch"
			return errors.New(errMsg)
		}
		if strings.TrimSpace(req.Summary) != "" {
			ent.Summary = strings.TrimSpace(req.Summary)
		}
		if req.Edges != nil {
			ent.Edges = req.Edges
		}
		ent.Version++
		ent.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
		ent.AuditChecksum = computeEntityChecksum(ent)
		newRaw, merr := json.Marshal(ent)
		if merr != nil {
			return merr
		}
		if perr := b.Put(key, newRaw); perr != nil {
			return perr
		}
		updated = ent
		return nil
	})
	if err != nil {
		if statusErr == 0 {
			statusErr, errCode, errMsg = http.StatusInternalServerError, "STORAGE_ERROR", err.Error()
		}
		auth.WriteJSONError(w, statusErr, errCode, errMsg)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Service) handleDelete(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "MISSING_ID", "id query parameter is required")
		return
	}
	var statusErr int
	var errCode, errMsg string
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketEntities))
		key := entityKey(p.TenantID, id)
		raw := b.Get(key)
		if raw == nil {
			statusErr, errCode, errMsg = http.StatusNotFound, "NOT_FOUND", "graph entity not found"
			return errors.New(errMsg)
		}
		var ent GraphEntity
		if err := json.Unmarshal(raw, &ent); err != nil {
			return err
		}
		if ent.DeletedAt != "" {
			statusErr, errCode, errMsg = http.StatusNotFound, "NOT_FOUND", "graph entity already deleted"
			return errors.New(errMsg)
		}
		now := time.Now().UTC().Format(time.RFC3339Nano)
		ent.DeletedAt = now
		ent.SyncStatus = "deleted"
		ent.Version++
		ent.UpdatedAt = now
		ent.AuditChecksum = computeEntityChecksum(ent)
		newRaw, merr := json.Marshal(ent)
		if merr != nil {
			return merr
		}
		return b.Put(key, newRaw)
	})
	if err != nil {
		if statusErr == 0 {
			statusErr, errCode, errMsg = http.StatusInternalServerError, "STORAGE_ERROR", err.Error()
		}
		auth.WriteJSONError(w, statusErr, errCode, errMsg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})
}

func (s *Service) listActive(tenantID string) []GraphEntity {
	items := make([]GraphEntity, 0)
	prefix := []byte(tenantID + "|")
	_ = s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket([]byte(bucketEntities)).Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var ent GraphEntity
			if err := json.Unmarshal(v, &ent); err == nil && ent.DeletedAt == "" {
				items = append(items, ent)
			}
		}
		return nil
	})
	return items
}

// multiHopSearch performs deterministic lexical seed matching + bounded multi-hop BFS graph traversal within a tenant.
func (s *Service) multiHopSearch(tenantID, query string, maxHops int) []map[string]any {
	all := s.listActive(tenantID)
	byID := make(map[string]GraphEntity, len(all))
	for _, e := range all {
		byID[e.ID] = e
	}
	ql := strings.ToLower(query)
	type nodeHit struct {
		ent   GraphEntity
		hop   int
		score float64
	}
	visited := make(map[string]nodeHit)
	queue := make([]string, 0)
	for _, e := range all {
		if strings.Contains(strings.ToLower(e.EntityName), ql) || strings.Contains(strings.ToLower(e.Summary), ql) {
			visited[e.ID] = nodeHit{ent: e, hop: 0, score: 1.0}
			queue = append(queue, e.ID)
		}
	}
	for hop := 1; hop <= maxHops && len(queue) > 0; hop++ {
		next := make([]string, 0)
		for _, curID := range queue {
			cur := byID[curID]
			curScore := visited[curID].score
			for _, edge := range cur.Edges {
				target, ok := byID[edge.TargetEntityID]
				if !ok {
					continue
				}
				w := edge.Weight
				if w <= 0 {
					w = 0.5
				}
				candScore := curScore * w * 0.85
				if prev, seen := visited[target.ID]; !seen || candScore > prev.score {
					visited[target.ID] = nodeHit{ent: target, hop: hop, score: candScore}
					next = append(next, target.ID)
				}
			}
		}
		queue = next
	}
	hits := make([]nodeHit, 0, len(visited))
	for _, h := range visited {
		hits = append(hits, h)
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].score != hits[j].score {
			return hits[i].score > hits[j].score
		}
		return hits[i].ent.ID < hits[j].ent.ID
	})
	out := make([]map[string]any, 0, len(hits))
	for _, h := range hits {
		out = append(out, map[string]any{
			"entity": h.ent,
			"hop":    h.hop,
			"score":  h.score,
		})
	}
	return out
}

func (s *Service) syncToOWN08(ctx context.Context, tenantID string, req createRequest) (string, bool, string) {
	if s.own08URL == "" {
		return "degraded_local", true, "OWN08_PROVIDER_UNAVAILABLE"
	}
	payload, _ := json.Marshal(map[string]any{
		"tenant_id":   tenantID,
		"entity_name": req.EntityName,
		"entity_type": req.EntityType,
		"edges":       req.Edges,
		"event_type":  CloudEventType,
	})
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, s.own08URL, bytes.NewReader(payload))
	if err != nil {
		return "degraded_local", true, "OWN08_PROVIDER_UNAVAILABLE"
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := s.own08Client.Do(ctx, tenantID, httpReq)
	if err != nil {
		return "degraded_local", true, "OWN08_PROVIDER_UNAVAILABLE"
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "degraded_local", true, "OWN08_PROVIDER_UNAVAILABLE"
	}
	return "indexed", false, "OWN08_INDEXED"
}

func entityKey(tenantID, id string) []byte {
	return []byte(tenantID + "|" + id)
}

func computeEntityChecksum(e GraphEntity) string {
	raw := fmt.Sprintf("%s|%s|%s|%s|%d|%d|%s", e.ID, e.TenantID, e.EntityName, e.EntityType, len(e.Edges), e.Version, e.DeletedAt)
	return crypto.SHA256Hex([]byte(raw))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
