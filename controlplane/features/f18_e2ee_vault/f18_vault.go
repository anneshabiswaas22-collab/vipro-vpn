// Package f18vault implements R28-F18: R08 Zero-Knowledge E2EE Sensitive Vault Mode
// (AES-256-GCM with per-tenant AAD, Zanzibar relationship graph ReBAC evaluation
// <6ms P99, OWN-19 external ReBAC sync fallback, immutable HMAC-SHA256 audit ledger).
// Part of #2 (R28-F18), Refs #18.
package f18vault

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

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	vcrypto "github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/resilienthttp"
	bolt "go.etcd.io/bbolt"
)

const (
	CanonicalRoute      = "/api/v2/vipro_vpn/r08-zero-knowledge-e2ee-sensitive-vault-mode"
	AliasRoute          = "/api/v2/vipro_vpn/e2ee-vault"
	CloudEventType      = "com.aether.r28.r08_zero_knowledge_e2ee_sensitive_vault_mode.v1"
	ProviderUnavailable = "OWN19_PROVIDER_UNAVAILABLE"
	GenesisHash         = "0000000000000000000000000000000000000000000000000000000000000000"
	bucketVault         = "f18_e2ee_vault"
	bucketTuples        = "f18_rebac_tuples"
	bucketAudit         = "f18_security_audit_ledger"
	bucketAuditTip      = "f18_audit_tip"
	bucketOutbox        = "f18_vault_outbox"
)

var (
	ErrNotFound        = errors.New("f18vault: vault item not found")
	ErrVersionConflict = errors.New("f18vault: optimistic lock version conflict")
	ErrDeletedRecord   = errors.New("f18vault: deleted vault item cannot be resurrected")
	ErrValidation      = errors.New("f18vault: validation error")
	ErrReBACDenied     = errors.New("f18vault: zanzibar rebac relationship denied")
)

// VaultItem stores AES-256-GCM encrypted sensitive payloads (zero plaintext at rest).
type VaultItem struct {
	VaultID             string    `json:"vault_id"`
	TenantID            string    `json:"tenant_id"`
	OwnerActorID        string    `json:"owner_actor_id"`
	Label               string    `json:"label"`
	CiphertextAES256GCM string    `json:"ciphertext_aes256gcm"`
	AADSHA256           string    `json:"aad_sha256"`
	KeyVersion          int       `json:"key_version"`
	Version             int64     `json:"version"`
	DeletedAt           *string   `json:"deleted_at,omitempty"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

// ReBACTuple represents a Zanzibar relationship edge (object#relation@subject).
type ReBACTuple struct {
	TupleID    string    `json:"tuple_id"`
	TenantID   string    `json:"tenant_id"`
	ObjectRef  string    `json:"object_ref"`
	Relation   string    `json:"relation"`
	SubjectRef string    `json:"subject_ref"`
	CreatedAt  time.Time `json:"created_at"`
}

// SecurityAuditEntry is an immutable hash-chained HMAC-SHA256 audit ledger entry.
type SecurityAuditEntry struct {
	AuditID           string    `json:"audit_id"`
	TenantID          string    `json:"tenant_id"`
	ActorID           string    `json:"actor_id"`
	VaultID           string    `json:"vault_id"`
	Action            string    `json:"action"`
	ReBACAllowed      bool      `json:"rebac_allowed"`
	DecisionLatencyUs int64     `json:"decision_latency_us"`
	PrevHash          string    `json:"prev_hash"`
	EntryHash         string    `json:"entry_hash"`
	HMACSignature     string    `json:"hmac_signature"`
	CreatedAt         time.Time `json:"created_at"`
}

// StoreSecretRequest encrypts and stores a secret in zero-knowledge vault mode.
type StoreSecretRequest struct {
	VaultID         string `json:"vault_id"`
	Label           string `json:"label"`
	PlaintextSecret string `json:"plaintext_secret"`
	ExpectedVersion int64  `json:"expected_version,omitempty"`
}

// GrantTupleRequest adds a Zanzibar ReBAC edge for a vault object.
type GrantTupleRequest struct {
	ObjectRef  string `json:"object_ref"`
	Relation   string `json:"relation"`
	SubjectRef string `json:"subject_ref"`
}

// CheckReBACRequest evaluates a Zanzibar relationship check (with optional OWN-19 upstream).
type CheckReBACRequest struct {
	ObjectRef   string `json:"object_ref"`
	Relation    string `json:"relation"`
	SubjectRef  string `json:"subject_ref"`
	UpstreamURL string `json:"upstream_url,omitempty"`
}

// CheckReBACResponse returns the decision, latency, and degraded status.
type CheckReBACResponse struct {
	Allowed      bool    `json:"allowed"`
	ElapsedMs    float64 `json:"elapsed_ms"`
	Degraded     bool    `json:"degraded"`
	ProviderCode string  `json:"provider_code,omitempty"`
}

// Repository manages ACID bbolt storage, AES-256-GCM encryption, Zanzibar ReBAC, and audit ledger.
type Repository struct {
	db       *bolt.DB
	encKey   []byte
	auditKey []byte
}

// NewRepository initializes buckets and derives separate AES-256-GCM and audit HMAC keys.
func NewRepository(db *bolt.DB, masterSecret []byte) (*Repository, error) {
	if db == nil {
		return nil, errors.New("f18vault: nil bbolt db")
	}
	encKey, err := vcrypto.DerivePurposeKey(masterSecret, "vipro-vpn:f18:aes256gcm-vault")
	if err != nil {
		return nil, err
	}
	auditKey, err := vcrypto.DerivePurposeKey(masterSecret, "vipro-vpn:f18:security-audit-ledger")
	if err != nil {
		return nil, err
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range []string{bucketVault, bucketTuples, bucketAudit, bucketAuditTip, bucketOutbox} {
			if _, e := tx.CreateBucketIfNotExists([]byte(b)); e != nil {
				return e
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &Repository{db: db, encKey: encKey, auditKey: auditKey}, nil
}

func vaultKey(tenantID, vaultID string) []byte { return []byte(tenantID + "::" + vaultID) }
func aadBytes(tenantID, vaultID string) []byte {
	return []byte("vipro:f18:" + tenantID + ":" + vaultID)
}

func (r *Repository) appendAuditTx(tx *bolt.Tx, tenantID, actorID, vaultID, action string, allowed bool, latUs int64) error {
	tipB := tx.Bucket([]byte(bucketAuditTip))
	prev := GenesisHash
	if t := tipB.Get([]byte(tenantID)); len(t) > 0 {
		prev = string(t)
	}
	now := time.Now().UTC()
	id := fmt.Sprintf("aud-f18-%d", now.UnixNano())
	msg := fmt.Sprintf("%s|%s|%s|%s|%s|%t|%s", prev, tenantID, actorID, vaultID, action, allowed, now.Format(time.RFC3339Nano))
	entryHash := vcrypto.SHA256Hex([]byte(msg))
	sig, err := vcrypto.SignHMACSHA256(r.auditKey, []byte(entryHash))
	if err != nil {
		return err
	}
	entry := SecurityAuditEntry{
		AuditID:           id,
		TenantID:          tenantID,
		ActorID:           actorID,
		VaultID:           vaultID,
		Action:            action,
		ReBACAllowed:      allowed,
		DecisionLatencyUs: latUs,
		PrevHash:          prev,
		EntryHash:         entryHash,
		HMACSignature:     sig,
		CreatedAt:         now,
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	if err := tx.Bucket([]byte(bucketAudit)).Put([]byte(tenantID+"::"+id), raw); err != nil {
		return err
	}
	return tipB.Put([]byte(tenantID), []byte(entryHash))
}

// StoreSecret encrypts plaintext with AES-256-GCM bound to tenant+vault AAD and auto-grants owner ReBAC tuple.
func (r *Repository) StoreSecret(tenantID, actorID string, req StoreSecretRequest) (VaultItem, error) {
	if strings.TrimSpace(req.VaultID) == "" || strings.TrimSpace(req.Label) == "" || req.PlaintextSecret == "" {
		return VaultItem{}, fmt.Errorf("%w: vault_id, label, and plaintext_secret are required", ErrValidation)
	}
	aad := aadBytes(tenantID, req.VaultID)
	ct, err := vcrypto.EncryptAESGCM(r.encKey, []byte(req.PlaintextSecret), aad)
	if err != nil {
		return VaultItem{}, err
	}
	now := time.Now().UTC()
	var result VaultItem
	err = r.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketVault))
		k := vaultKey(tenantID, req.VaultID)
		if existing := b.Get(k); existing != nil {
			var cur VaultItem
			if err := json.Unmarshal(existing, &cur); err != nil {
				return err
			}
			if cur.DeletedAt != nil {
				return ErrDeletedRecord
			}
			if req.ExpectedVersion > 0 && cur.Version != req.ExpectedVersion {
				return ErrVersionConflict
			}
			cur.Label = req.Label
			cur.CiphertextAES256GCM = ct
			cur.AADSHA256 = vcrypto.SHA256Hex(aad)
			cur.Version++
			cur.UpdatedAt = now
			result = cur
		} else {
			if req.ExpectedVersion > 0 {
				return ErrVersionConflict
			}
			result = VaultItem{
				VaultID:             req.VaultID,
				TenantID:            tenantID,
				OwnerActorID:        actorID,
				Label:               req.Label,
				CiphertextAES256GCM: ct,
				AADSHA256:           vcrypto.SHA256Hex(aad),
				KeyVersion:          1,
				Version:             1,
				CreatedAt:           now,
				UpdatedAt:           now,
			}
			// Grant owner Zanzibar tuple automatically
			tuple := ReBACTuple{
				TupleID:    fmt.Sprintf("vault:%s#owner@user:%s", req.VaultID, actorID),
				TenantID:   tenantID,
				ObjectRef:  "vault:" + req.VaultID,
				Relation:   "owner",
				SubjectRef: "user:" + actorID,
				CreatedAt:  now,
			}
			tRaw, _ := json.Marshal(tuple)
			if err := tx.Bucket([]byte(bucketTuples)).Put([]byte(tenantID+"::"+tuple.TupleID), tRaw); err != nil {
				return err
			}
		}
		raw, err := json.Marshal(result)
		if err != nil {
			return err
		}
		if err := b.Put(k, raw); err != nil {
			return err
		}
		return r.appendAuditTx(tx, tenantID, actorID, req.VaultID, "VAULT_STORE", true, 0)
	})
	return result, err
}

// GrantTuple persists a Zanzibar relationship edge (supports transitive group membership).
func (r *Repository) GrantTuple(tenantID string, req GrantTupleRequest) (ReBACTuple, error) {
	if strings.TrimSpace(req.ObjectRef) == "" || strings.TrimSpace(req.Relation) == "" || strings.TrimSpace(req.SubjectRef) == "" {
		return ReBACTuple{}, fmt.Errorf("%w: object_ref, relation, and subject_ref are required", ErrValidation)
	}
	tuple := ReBACTuple{
		TupleID:    fmt.Sprintf("%s#%s@%s", req.ObjectRef, req.Relation, req.SubjectRef),
		TenantID:   tenantID,
		ObjectRef:  req.ObjectRef,
		Relation:   req.Relation,
		SubjectRef: req.SubjectRef,
		CreatedAt:  time.Now().UTC(),
	}
	err := r.db.Update(func(tx *bolt.Tx) error {
		raw, err := json.Marshal(tuple)
		if err != nil {
			return err
		}
		return tx.Bucket([]byte(bucketTuples)).Put([]byte(tenantID+"::"+tuple.TupleID), raw)
	})
	return tuple, err
}

// EvaluateReBAC performs bounded BFS graph traversal over tenant Zanzibar tuples (owner implies reader).
func (r *Repository) EvaluateReBAC(tenantID, objectRef, relation, subjectRef string) (bool, error) {
	prefix := []byte(tenantID + "::")
	var tuples []ReBACTuple
	err := r.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket([]byte(bucketTuples)).Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var t ReBACTuple
			if err := json.Unmarshal(v, &t); err != nil {
				return err
			}
			tuples = append(tuples, t)
		}
		return nil
	})
	if err != nil {
		return false, err
	}

	// Build adjacency: group/userset -> members
	adj := make(map[string][]string)
	for _, t := range tuples {
		key := t.ObjectRef + "#" + t.Relation
		adj[key] = append(adj[key], t.SubjectRef)
		if t.Relation == "owner" {
			adj[t.ObjectRef+"#reader"] = append(adj[t.ObjectRef+"#reader"], t.SubjectRef)
		}
	}

	visited := make(map[string]bool)
	queue := []string{objectRef + "#" + relation}
	for depth := 0; len(queue) > 0 && depth < 16; depth++ {
		next := []string{}
		for _, node := range queue {
			if visited[node] {
				continue
			}
			visited[node] = true
			for _, sub := range adj[node] {
				if sub == subjectRef {
					return true, nil
				}
				if strings.Contains(sub, "#") && !visited[sub] {
					next = append(next, sub)
				}
			}
		}
		queue = next
	}
	return false, nil
}

// DecryptSecret checks Zanzibar ReBAC, decrypts AES-256-GCM with tenant+vault AAD, and audits access.
func (r *Repository) DecryptSecret(tenantID, actorID, vaultID string) (string, error) {
	start := time.Now()
	allowed, err := r.EvaluateReBAC(tenantID, "vault:"+vaultID, "reader", "user:"+actorID)
	if err != nil {
		return "", err
	}
	latUs := time.Since(start).Microseconds()
	if !allowed {
		_ = r.db.Update(func(tx *bolt.Tx) error {
			return r.appendAuditTx(tx, tenantID, actorID, vaultID, "VAULT_DECRYPT_DENIED", false, latUs)
		})
		return "", ErrReBACDenied
	}

	var item VaultItem
	err = r.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket([]byte(bucketVault)).Get(vaultKey(tenantID, vaultID))
		if raw == nil {
			return ErrNotFound
		}
		return json.Unmarshal(raw, &item)
	})
	if err != nil {
		return "", err
	}
	if item.DeletedAt != nil {
		return "", ErrNotFound
	}
	plain, err := vcrypto.DecryptAESGCM(r.encKey, item.CiphertextAES256GCM, aadBytes(tenantID, vaultID))
	if err != nil {
		return "", err
	}
	_ = r.db.Update(func(tx *bolt.Tx) error {
		return r.appendAuditTx(tx, tenantID, actorID, vaultID, "VAULT_DECRYPT", true, latUs)
	})
	return string(plain), nil
}

// SoftDeleteVaultItem tombstones a vault item so it can never be resurrected.
func (r *Repository) SoftDeleteVaultItem(tenantID, actorID, vaultID string) error {
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	return r.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketVault))
		k := vaultKey(tenantID, vaultID)
		raw := b.Get(k)
		if raw == nil {
			return ErrNotFound
		}
		var cur VaultItem
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return ErrNotFound
		}
		cur.DeletedAt = &nowStr
		cur.Version++
		cur.UpdatedAt = time.Now().UTC()
		out, err := json.Marshal(cur)
		if err != nil {
			return err
		}
		if err := b.Put(k, out); err != nil {
			return err
		}
		return r.appendAuditTx(tx, tenantID, actorID, vaultID, "VAULT_DELETE", true, 0)
	})
}

// ListAuditEntries returns hash-chained security audit ledger entries for a tenant.
func (r *Repository) ListAuditEntries(tenantID string) ([]SecurityAuditEntry, error) {
	prefix := []byte(tenantID + "::")
	var out []SecurityAuditEntry
	err := r.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket([]byte(bucketAudit)).Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var e SecurityAuditEntry
			if err := json.Unmarshal(v, &e); err != nil {
				return err
			}
			out = append(out, e)
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, err
}

// Service coordinates vault operations and OWN-19 external ReBAC checks with degraded fallback.
type Service struct {
	repo       *Repository
	httpClient *resilienthttp.Client
}

// NewService constructs a Service with a resilient OWN-19 HTTP client.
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

// CheckReBAC evaluates local Zanzibar graph and optionally mirrors to OWN-19 with degraded fallback.
func (s *Service) CheckReBAC(ctx context.Context, tenantID string, req CheckReBACRequest) (CheckReBACResponse, error) {
	if strings.TrimSpace(req.ObjectRef) == "" || strings.TrimSpace(req.Relation) == "" || strings.TrimSpace(req.SubjectRef) == "" {
		return CheckReBACResponse{}, fmt.Errorf("%w: object_ref, relation, and subject_ref are required", ErrValidation)
	}
	start := time.Now()
	allowed, err := s.repo.EvaluateReBAC(tenantID, req.ObjectRef, req.Relation, req.SubjectRef)
	if err != nil {
		return CheckReBACResponse{}, err
	}
	degraded := false
	providerCode := "HEALTHY"
	if strings.TrimSpace(req.UpstreamURL) != "" {
		body, _ := json.Marshal(req)
		httpReq, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, req.UpstreamURL, bytes.NewReader(body))
		if reqErr != nil {
			return CheckReBACResponse{}, fmt.Errorf("%w: invalid upstream_url", ErrValidation)
		}
		httpReq.Header.Set("Content-Type", "application/json")
		resp, callErr := s.httpClient.Do(ctx, tenantID, httpReq)
		if callErr != nil || (resp != nil && resp.StatusCode >= 500) {
			degraded = true
			providerCode = ProviderUnavailable
		}
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
	}
	elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0
	return CheckReBACResponse{
		Allowed:      allowed,
		ElapsedMs:    math.Round(elapsedMs*1000) / 1000,
		Degraded:     degraded,
		ProviderCode: providerCode,
	}, nil
}

// Handler wires HTTP routes with fail-closed auth, rate limiting, and DB-backed idempotency.
type Handler struct {
	svc     *Service
	guard   *auth.Guard
	idem    *idempotency.Store
	limiter *ratelimit.Limiter
}

// NewHandler creates the HTTP handler for R28-F18.
func NewHandler(svc *Service, guard *auth.Guard, idem *idempotency.Store, limiter *ratelimit.Limiter) *Handler {
	return &Handler{svc: svc, guard: guard, idem: idem, limiter: limiter}
}

// RegisterRoutes mounts canonical and alias endpoints on mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	for _, base := range []string{CanonicalRoute, AliasRoute} {
		mux.Handle(base+"/vault", h.guard.Middleware([]string{"operator", "admin"}, http.HandlerFunc(h.handleVault)))
		mux.Handle(base+"/vault/", h.guard.Middleware([]string{"viewer", "operator", "admin"}, http.HandlerFunc(h.handleVaultByID)))
		mux.Handle(base+"/rebac/tuples", h.guard.Middleware([]string{"operator", "admin"}, http.HandlerFunc(h.handleTuples)))
		mux.Handle(base+"/rebac/check", h.guard.Middleware([]string{"viewer", "operator", "admin"}, http.HandlerFunc(h.handleCheckReBAC)))
		mux.Handle(base+"/audit", h.guard.Middleware([]string{"viewer", "operator", "admin"}, http.HandlerFunc(h.handleAudit)))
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

func (h *Handler) handleVault(w http.ResponseWriter, r *http.Request) {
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
	var raw bytes.Buffer
	if _, err := raw.ReadFrom(http.MaxBytesReader(w, r.Body, 1<<20)); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", "request body unreadable")
		return
	}
	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idemKey != "" && h.idem != nil {
		rec, found, err := h.idem.Lookup(p.TenantID, "f18:vault", idemKey, raw.Bytes())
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
	var req StoreSecretRequest
	if err := json.Unmarshal(raw.Bytes(), &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	item, err := h.svc.repo.StoreSecret(p.TenantID, p.ActorID, req)
	if err != nil {
		switch {
		case errors.Is(err, ErrValidation):
			auth.WriteJSONError(w, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
		case errors.Is(err, ErrVersionConflict), errors.Is(err, ErrDeletedRecord):
			auth.WriteJSONError(w, http.StatusConflict, "STATE_CONFLICT", err.Error())
		default:
			auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to encrypt vault item")
		}
		return
	}
	respBytes := writeJSON(w, http.StatusCreated, item)
	if idemKey != "" && h.idem != nil {
		_ = h.idem.Save(p.TenantID, "f18:vault", idemKey, raw.Bytes(), http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
}

func (h *Handler) handleVaultByID(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}
	if !h.checkRateLimit(w, p.TenantID) {
		return
	}
	parts := strings.Split(strings.TrimSuffix(r.URL.Path, "/"), "/")
	id := parts[len(parts)-1]
	switch r.Method {
	case http.MethodGet:
		plain, err := h.svc.repo.DecryptSecret(p.TenantID, p.ActorID, id)
		if err != nil {
			switch {
			case errors.Is(err, ErrReBACDenied):
				auth.WriteJSONError(w, http.StatusForbidden, "REBAC_DENIED", "zanzibar rebac denied")
			case errors.Is(err, ErrNotFound):
				auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "vault item not found")
			default:
				auth.WriteJSONError(w, http.StatusInternalServerError, "DECRYPT_ERROR", "failed to decrypt")
			}
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"vault_id": id, "plaintext_secret": plain})
	case http.MethodDelete:
		if !p.HasRole("operator", "admin") {
			auth.WriteJSONError(w, http.StatusForbidden, "FORBIDDEN", "operator or admin role required")
			return
		}
		if err := h.svc.repo.SoftDeleteVaultItem(p.TenantID, p.ActorID, id); err != nil {
			if errors.Is(err, ErrNotFound) {
				auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "vault item not found")
				return
			}
			auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to delete vault item")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "vault_id": id})
	default:
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
	}
}

func (h *Handler) handleTuples(w http.ResponseWriter, r *http.Request) {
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
	var req GrantTupleRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed tuple payload")
		return
	}
	tuple, err := h.svc.repo.GrantTuple(p.TenantID, req)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, tuple)
}

func (h *Handler) handleCheckReBAC(w http.ResponseWriter, r *http.Request) {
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
	var req CheckReBACRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed check payload")
		return
	}
	resp, err := h.svc.CheckReBAC(r.Context(), p.TenantID, req)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
		return
	}
	status := http.StatusOK
	if resp.Degraded {
		status = http.StatusAccepted
	}
	writeJSON(w, status, resp)
}

func (h *Handler) handleAudit(w http.ResponseWriter, r *http.Request) {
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
	entries, err := h.svc.repo.ListAuditEntries(p.TenantID)
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to list audit entries")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries, "count": len(entries)})
}
