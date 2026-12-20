package f27_sso_scim

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/resilienthttp"
	bolt "go.etcd.io/bbolt"
)

const (
	CanonicalRoute = "/api/v2/vipro_vpn/sso-saml-oidc-scim-immutable-audit-log"
	AliasRoute     = "/api/v2/enterprise/sso/scim"
	CloudEventType = "com.aether.r28.sso_saml_oidc_scim_immutable_audit_log.v1"
	ProviderCode   = "OWN19"

	bucketSyncs     = "f27_scim_syncs"
	bucketAudit     = "f27_immutable_audit"
	bucketAuditHead = "f27_audit_head"
	idemScope       = "f27_sso_scim"
)

// SyncRecord persists a tenant-isolated SSO/SCIM-to-R22 mapping with AES-256-GCM encrypted secrets.
type SyncRecord struct {
	ID                   string   `json:"id"`
	TenantID             string   `json:"tenant_id"`
	ActorID              string   `json:"actor_id"`
	IdempotencyKey       string   `json:"idempotency_key"`
	Protocol             string   `json:"protocol"`
	IdPIssuer            string   `json:"idp_issuer"`
	EncryptedSecretB64   string   `json:"encrypted_secret_b64"`
	SCIMGroupID          string   `json:"scim_group_id"`
	ReBACRelation        string   `json:"rebac_relation"`
	ReBACObject          string   `json:"rebac_object"`
	Members              []string `json:"members"`
	SyncStatus           string   `json:"sync_status"`
	DegradedFallbackUsed bool     `json:"degraded_fallback_used"`
	ProviderStatus       string   `json:"provider_status"`
	CloudEventType       string   `json:"cloud_event_type"`
	Version              int64    `json:"version"`
	AuditChecksum        string   `json:"audit_checksum"`
	CreatedAt            string   `json:"created_at"`
	UpdatedAt            string   `json:"updated_at"`
	DeletedAt            string   `json:"deleted_at,omitempty"`
}

// AuditEntry is an immutable, SHA-256 hash-chained, Ed25519-signed audit ledger entry.
type AuditEntry struct {
	Seq           uint64 `json:"seq"`
	TenantID      string `json:"tenant_id"`
	EventID       string `json:"event_id"`
	ActorID       string `json:"actor_id"`
	Action        string `json:"action"`
	ResourceID    string `json:"resource_id"`
	PrevHash      string `json:"prev_hash"`
	EntryHash     string `json:"entry_hash"`
	Ed25519SigHex string `json:"ed25519_sig_hex"`
	CreatedAt     string `json:"created_at"`
}

type createRequest struct {
	Protocol      string   `json:"protocol"`
	IdPIssuer     string   `json:"idp_issuer"`
	ClientSecret  string   `json:"client_secret"`
	SCIMGroupID   string   `json:"scim_group_id"`
	ReBACRelation string   `json:"rebac_relation"`
	ReBACObject   string   `json:"rebac_object"`
	Members       []string `json:"members"`
}

type updateRequest struct {
	ID            string   `json:"id"`
	Version       int64    `json:"version"`
	ReBACRelation string   `json:"rebac_relation,omitempty"`
	Members       []string `json:"members,omitempty"`
}

// Config configures the R28-F27 service.
type Config struct {
	DB              *bolt.DB
	Guard           *auth.Guard
	MasterKey       []byte
	OWN19Endpoint   string
	AllowLoopback   bool
	RateLimitPerSec float64
	RateLimitBurst  int
}

// Service implements R28-F27 with ACID bbolt storage, AES-256-GCM secret sealing, and Ed25519 audit chain.
type Service struct {
	db          *bolt.DB
	guard       *auth.Guard
	idem        *idempotency.Store
	limiter     *ratelimit.Limiter
	own19Client *resilienthttp.Client
	own19URL    string
	encKey      []byte
	auditPub    ed25519.PublicKey
	auditPriv   ed25519.PrivateKey
	mu          sync.Mutex
}

func NewService(cfg Config) (*Service, error) {
	if cfg.DB == nil || cfg.Guard == nil {
		return nil, errors.New("f27: db and auth guard are required")
	}
	if len(cfg.MasterKey) < 16 {
		return nil, errors.New("f27: master key must be at least 16 bytes")
	}
	encKey, err := crypto.DerivePurposeKey(cfg.MasterKey, "f27-idp-secret-aes256gcm")
	if err != nil {
		return nil, fmt.Errorf("f27: derive encryption key: %w", err)
	}
	pub, priv, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		return nil, fmt.Errorf("f27: generate ed25519 keypair: %w", err)
	}
	idem, err := idempotency.NewStore(cfg.DB)
	if err != nil {
		return nil, fmt.Errorf("f27: init idempotency store: %w", err)
	}
	err = cfg.DB.Update(func(tx *bolt.Tx) error {
		for _, b := range []string{bucketSyncs, bucketAudit, bucketAuditHead} {
			if _, berr := tx.CreateBucketIfNotExists([]byte(b)); berr != nil {
				return berr
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("f27: init buckets: %w", err)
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
		own19Client: client,
		own19URL:    strings.TrimSpace(cfg.OWN19Endpoint),
		encKey:      encKey,
		auditPub:    pub,
		auditPriv:   priv,
	}, nil
}

// AuditPublicKey returns the Ed25519 public key used to verify immutable audit log entries.
func (s *Service) AuditPublicKey() ed25519.PublicKey {
	return s.auditPub
}

// RegisterRoutes mounts canonical and alias endpoints behind fail-closed auth.Guard.
func (s *Service) RegisterRoutes(mux *http.ServeMux) {
	handler := s.guard.Middleware([]string{"admin", "security_admin", "operator"}, http.HandlerFunc(s.handle))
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
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", "failed to read request body")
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
	req.Protocol = strings.ToLower(strings.TrimSpace(req.Protocol))
	if req.Protocol != "saml2" && req.Protocol != "oidc" && req.Protocol != "scim2" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROTOCOL", "protocol must be saml2, oidc, or scim2")
		return
	}
	if strings.TrimSpace(req.IdPIssuer) == "" || strings.TrimSpace(req.ClientSecret) == "" ||
		strings.TrimSpace(req.SCIMGroupID) == "" || strings.TrimSpace(req.ReBACRelation) == "" ||
		strings.TrimSpace(req.ReBACObject) == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "MISSING_FIELDS", "idp_issuer, client_secret, scim_group_id, rebac_relation, and rebac_object are required")
		return
	}

	ciphertext, err := crypto.EncryptAESGCM(s.encKey, []byte(req.ClientSecret), []byte(p.TenantID+":"+req.SCIMGroupID))
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "CRYPTO_ERROR", "failed to encrypt IdP secret")
		return
	}

	syncStatus, degraded, providerStatus := s.syncToOWN19(r.Context(), p.TenantID, req.SCIMGroupID, req.ReBACRelation, req.ReBACObject, req.Members)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	id := "scim-" + crypto.SHA256Hex([]byte(p.TenantID + "|" + idemKey + "|" + req.SCIMGroupID))[:16]

	rec := SyncRecord{
		ID:                   id,
		TenantID:             p.TenantID,
		ActorID:              p.ActorID,
		IdempotencyKey:       idemKey,
		Protocol:             req.Protocol,
		IdPIssuer:            strings.TrimSpace(req.IdPIssuer),
		EncryptedSecretB64:   ciphertext,
		SCIMGroupID:          strings.TrimSpace(req.SCIMGroupID),
		ReBACRelation:        strings.TrimSpace(req.ReBACRelation),
		ReBACObject:          strings.TrimSpace(req.ReBACObject),
		Members:              req.Members,
		SyncStatus:           syncStatus,
		DegradedFallbackUsed: degraded,
		ProviderStatus:       providerStatus,
		CloudEventType:       CloudEventType,
		Version:              1,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	rec.AuditChecksum = computeSyncChecksum(rec)

	var auditEntry AuditEntry
	err = s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketSyncs))
		key := syncKey(p.TenantID, rec.ID)
		if existingRaw := b.Get(key); existingRaw != nil {
			var existing SyncRecord
			if uerr := json.Unmarshal(existingRaw, &existing); uerr == nil && existing.DeletedAt != "" {
				return errors.New("soft-deleted record cannot be resurrected")
			}
		}
		raw, merr := json.Marshal(rec)
		if merr != nil {
			return merr
		}
		if perr := b.Put(key, raw); perr != nil {
			return perr
		}
		var aerr error
		auditEntry, aerr = s.appendAuditTx(tx, p.TenantID, p.ActorID, "scim.sync.create", rec.ID, now)
		return aerr
	})
	if err != nil {
		if strings.Contains(err.Error(), "resurrected") {
			auth.WriteJSONError(w, http.StatusConflict, "DELETED_CONFLICT", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", "failed to persist sync record")
		return
	}

	respObj := map[string]any{
		"sync":        rec,
		"audit_entry": auditEntry,
	}
	respBytes, _ := json.Marshal(respObj)
	_ = s.idem.Save(p.TenantID, idemScope, idemKey, bodyBytes, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(respBytes)
}

func (s *Service) handleGet(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	if r.URL.Query().Get("view") == "audit" {
		entries, valid, err := s.listAndVerifyAudit(p.TenantID)
		if err != nil {
			auth.WriteJSONError(w, http.StatusInternalServerError, "AUDIT_ERROR", "failed to read audit log")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"tenant_id":   p.TenantID,
			"chain_valid": valid,
			"entries":     entries,
		})
		return
	}

	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id != "" {
		var rec SyncRecord
		found := false
		_ = s.db.View(func(tx *bolt.Tx) error {
			raw := tx.Bucket([]byte(bucketSyncs)).Get(syncKey(p.TenantID, id))
			if raw != nil {
				if err := json.Unmarshal(raw, &rec); err == nil && rec.DeletedAt == "" {
					found = true
				}
			}
			return nil
		})
		if !found {
			auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "sync record not found")
			return
		}
		writeJSON(w, http.StatusOK, rec)
		return
	}

	items := make([]SyncRecord, 0)
	prefix := []byte(p.TenantID + "|")
	_ = s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket([]byte(bucketSyncs)).Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var rec SyncRecord
			if err := json.Unmarshal(v, &rec); err == nil && rec.DeletedAt == "" {
				items = append(items, rec)
			}
		}
		return nil
	})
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

	var updated SyncRecord
	var statusErr int
	var errCode, errMsg string
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketSyncs))
		key := syncKey(p.TenantID, req.ID)
		raw := b.Get(key)
		if raw == nil {
			statusErr, errCode, errMsg = http.StatusNotFound, "NOT_FOUND", "sync record not found"
			return errors.New(errMsg)
		}
		var rec SyncRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			statusErr, errCode, errMsg = http.StatusInternalServerError, "DECODE_ERROR", "corrupt record"
			return err
		}
		if rec.DeletedAt != "" {
			statusErr, errCode, errMsg = http.StatusConflict, "DELETED_CONFLICT", "cannot update soft-deleted record"
			return errors.New(errMsg)
		}
		if rec.Version != req.Version {
			statusErr, errCode, errMsg = http.StatusConflict, "VERSION_CONFLICT", "optimistic lock version mismatch"
			return errors.New(errMsg)
		}
		if strings.TrimSpace(req.ReBACRelation) != "" {
			rec.ReBACRelation = strings.TrimSpace(req.ReBACRelation)
		}
		if req.Members != nil {
			rec.Members = req.Members
		}
		now := time.Now().UTC().Format(time.RFC3339Nano)
		rec.Version++
		rec.UpdatedAt = now
		rec.AuditChecksum = computeSyncChecksum(rec)
		newRaw, merr := json.Marshal(rec)
		if merr != nil {
			return merr
		}
		if perr := b.Put(key, newRaw); perr != nil {
			return perr
		}
		if _, aerr := s.appendAuditTx(tx, p.TenantID, p.ActorID, "scim.sync.update", rec.ID, now); aerr != nil {
			return aerr
		}
		updated = rec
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
		b := tx.Bucket([]byte(bucketSyncs))
		key := syncKey(p.TenantID, id)
		raw := b.Get(key)
		if raw == nil {
			statusErr, errCode, errMsg = http.StatusNotFound, "NOT_FOUND", "sync record not found"
			return errors.New(errMsg)
		}
		var rec SyncRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return err
		}
		if rec.DeletedAt != "" {
			statusErr, errCode, errMsg = http.StatusNotFound, "NOT_FOUND", "sync record already deleted"
			return errors.New(errMsg)
		}
		now := time.Now().UTC().Format(time.RFC3339Nano)
		rec.DeletedAt = now
		rec.SyncStatus = "revoked"
		rec.Version++
		rec.UpdatedAt = now
		rec.AuditChecksum = computeSyncChecksum(rec)
		newRaw, merr := json.Marshal(rec)
		if merr != nil {
			return merr
		}
		if perr := b.Put(key, newRaw); perr != nil {
			return perr
		}
		_, aerr := s.appendAuditTx(tx, p.TenantID, p.ActorID, "scim.sync.delete", rec.ID, now)
		return aerr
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

func (s *Service) syncToOWN19(ctx context.Context, tenantID, groupID, rel, obj string, members []string) (string, bool, string) {
	if s.own19URL == "" {
		return "degraded_local", true, "OWN19_PROVIDER_UNAVAILABLE"
	}
	payload, _ := json.Marshal(map[string]any{
		"tenant_id":      tenantID,
		"scim_group_id":  groupID,
		"rebac_relation": rel,
		"rebac_object":   obj,
		"members":        members,
		"event_type":     CloudEventType,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.own19URL, bytes.NewReader(payload))
	if err != nil {
		return "degraded_local", true, "OWN19_PROVIDER_UNAVAILABLE"
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.own19Client.Do(ctx, tenantID, req)
	if err != nil {
		return "degraded_local", true, "OWN19_PROVIDER_UNAVAILABLE"
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "degraded_local", true, "OWN19_PROVIDER_UNAVAILABLE"
	}
	return "synced", false, "OWN19_SYNCED"
}

func (s *Service) appendAuditTx(tx *bolt.Tx, tenantID, actorID, action, resourceID, ts string) (AuditEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	headBucket := tx.Bucket([]byte(bucketAuditHead))
	auditBucket := tx.Bucket([]byte(bucketAudit))

	var seq uint64 = 1
	prevHash := "genesis"
	if headRaw := headBucket.Get([]byte(tenantID)); headRaw != nil {
		var head struct {
			Seq  uint64 `json:"seq"`
			Hash string `json:"hash"`
		}
		if err := json.Unmarshal(headRaw, &head); err == nil {
			seq = head.Seq + 1
			prevHash = head.Hash
		}
	}

	eventID := fmt.Sprintf("aud-%s-%06d", tenantID, seq)
	canonical := fmt.Sprintf("%d|%s|%s|%s|%s|%s|%s", seq, tenantID, eventID, actorID, action, resourceID, prevHash)
	entryHash := crypto.SHA256Hex([]byte(canonical))
	sig := crypto.SignEd25519(s.auditPriv, []byte(entryHash))

	entry := AuditEntry{
		Seq:           seq,
		TenantID:      tenantID,
		EventID:       eventID,
		ActorID:       actorID,
		Action:        action,
		ResourceID:    resourceID,
		PrevHash:      prevHash,
		EntryHash:     entryHash,
		Ed25519SigHex: sig,
		CreatedAt:     ts,
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return AuditEntry{}, err
	}
	if err := auditBucket.Put(auditKey(tenantID, seq), raw); err != nil {
		return AuditEntry{}, err
	}
	headBytes, _ := json.Marshal(map[string]any{"seq": seq, "hash": entryHash})
	if err := headBucket.Put([]byte(tenantID), headBytes); err != nil {
		return AuditEntry{}, err
	}
	return entry, nil
}

func (s *Service) listAndVerifyAudit(tenantID string) ([]AuditEntry, bool, error) {
	entries := make([]AuditEntry, 0)
	prefix := []byte(tenantID + "|")
	err := s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket([]byte(bucketAudit)).Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var e AuditEntry
			if uerr := json.Unmarshal(v, &e); uerr != nil {
				return uerr
			}
			entries = append(entries, e)
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	prev := "genesis"
	valid := true
	for _, e := range entries {
		if e.PrevHash != prev {
			valid = false
			break
		}
		canonical := fmt.Sprintf("%d|%s|%s|%s|%s|%s|%s", e.Seq, e.TenantID, e.EventID, e.ActorID, e.Action, e.ResourceID, e.PrevHash)
		expected := crypto.SHA256Hex([]byte(canonical))
		if e.EntryHash != expected || !crypto.VerifyEd25519(s.auditPub, []byte(e.EntryHash), e.Ed25519SigHex) {
			valid = false
			break
		}
		prev = e.EntryHash
	}
	return entries, valid, nil
}

func syncKey(tenantID, id string) []byte {
	return []byte(tenantID + "|" + id)
}

func auditKey(tenantID string, seq uint64) []byte {
	buf := make([]byte, len(tenantID)+1+8)
	copy(buf, tenantID)
	buf[len(tenantID)] = '|'
	binary.BigEndian.PutUint64(buf[len(tenantID)+1:], seq)
	return buf
}

func computeSyncChecksum(r SyncRecord) string {
	raw := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%d|%s", r.ID, r.TenantID, r.Protocol, r.SCIMGroupID, r.ReBACRelation, r.ReBACObject, r.Version, r.DeletedAt)
	return crypto.SHA256Hex([]byte(raw))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
