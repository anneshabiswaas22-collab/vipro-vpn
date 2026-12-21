package f04_regional_health_reports

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"go.etcd.io/bbolt"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/resilienthttp"
)

const (
	FeatureCode                = "R28-F04"
	CloudEventType             = "com.aether.r28.f04_regional_health_reports.v1"
	CanonicalRoute             = "/api/v2/vipro_vpn/regional-health-reports"
	AliasRoute                 = "/api/v2/core/regional-health"
	ProviderCode               = "CORE04"
	ErrCodeProviderUnavailable = "CORE04_PROVIDER_UNAVAILABLE"

	maxBodyBytes = 1 << 20
)

var (
	recordsBucket = []byte("f04_records")
	ledgerBucket  = []byte("f04_ledger")
	readRoles     = []string{"admin", "operator", "viewer", "reader"}
	writeRoles    = []string{"admin", "operator"}
	validModes    = map[string]bool{
		"signed_probe":    true,
		"quorum_verified": true,
		"degraded_cache":  true,
	}
)

var (
	errNotFound        = errors.New("health_report record not found")
	errVersionConflict = errors.New("optimistic locking version conflict")
	errTombstoned      = errors.New("health_report record is soft-deleted and cannot be resurrected")
)

type Config struct {
	DB                   *bbolt.DB
	Guard                *auth.Guard
	HMACKey              []byte
	Limiter              *ratelimit.Limiter
	AllowLoopbackForTest bool
}

type Record struct {
	ID                   string `json:"id"`
	TenantID             string `json:"tenant_id"`
	Name                 string `json:"name"`
	Mode                 string `json:"mode"`
	QuotaLimit           int    `json:"quota_limit"`
	AppliedCount         int    `json:"applied_count"`
	ProbeURL             string `json:"probe_url,omitempty"`
	PayloadDigest        string `json:"payload_digest"`
	Signature            string `json:"signature"`
	DegradedFallbackUsed bool   `json:"degraded_fallback_used"`
	LastProbeCode        string `json:"last_probe_code,omitempty"`
	Version              int    `json:"version"`
	CreatedBy            string `json:"created_by"`
	UpdatedBy            string `json:"updated_by"`
	CreatedAt            string `json:"created_at"`
	UpdatedAt            string `json:"updated_at"`
	DeletedAt            string `json:"deleted_at,omitempty"`
	DeletedBy            string `json:"deleted_by,omitempty"`
}

type LedgerEntry struct {
	EntryID     string `json:"entry_id"`
	RecordID    string `json:"record_id"`
	TenantID    string `json:"tenant_id"`
	Action      string `json:"action"`
	PayloadHash string `json:"payload_hash"`
	ActorID     string `json:"actor_id"`
	RecordedAt  string `json:"recorded_at"`
}

type createReq struct {
	Name       string `json:"name"`
	Mode       string `json:"mode"`
	QuotaLimit int    `json:"quota_limit"`
	ProbeURL   string `json:"probe_url"`
}

type updateReq struct {
	Name       string `json:"name"`
	Mode       string `json:"mode"`
	QuotaLimit int    `json:"quota_limit"`
	ProbeURL   string `json:"probe_url"`
	Version    int    `json:"version"`
}

type Service struct {
	db      *bbolt.DB
	guard   *auth.Guard
	hmacKey []byte
	idem    *idempotency.Store
	limiter *ratelimit.Limiter
	httpCli *resilienthttp.Client
	seq     atomic.Uint64
}

func NewService(cfg Config) (*Service, error) {
	if cfg.DB == nil {
		return nil, errors.New("bbolt DB is required")
	}
	if cfg.Guard == nil {
		return nil, errors.New("auth guard is required")
	}
	if len(cfg.HMACKey) < 16 {
		return nil, errors.New("hmac key must be at least 16 bytes")
	}
	if err := cfg.DB.Update(func(tx *bbolt.Tx) error {
		if _, err := tx.CreateBucketIfNotExists(recordsBucket); err != nil {
			return err
		}
		if _, err := tx.CreateBucketIfNotExists(ledgerBucket); err != nil {
			return err
		}
		return nil
	}); err != nil {
		return nil, err
	}
	idem, err := idempotency.NewStore(cfg.DB)
	if err != nil {
		return nil, err
	}
	lim := cfg.Limiter
	if lim == nil {
		lim = ratelimit.NewLimiter(60, 120)
	}
	cli := resilienthttp.NewClient(resilienthttp.Config{
		ProviderCode:         ErrCodeProviderUnavailable,
		RequestTimeout:       3 * time.Second,
		FailureLimit:         5,
		Window:               30 * time.Second,
		AllowLoopbackForTest: cfg.AllowLoopbackForTest,
	})
	return &Service{
		db:      cfg.DB,
		guard:   cfg.Guard,
		hmacKey: append([]byte(nil), cfg.HMACKey...),
		idem:    idem,
		limiter: lim,
		httpCli: cli,
	}, nil
}

func (s *Service) sign(tenantID, id, name, mode string, quota, version int) (string, string) {
	raw := fmt.Sprintf("%s|%s|%s|%s|%d|%d", tenantID, id, name, mode, quota, version)
	d := sha256.Sum256([]byte(raw))
	digest := hex.EncodeToString(d[:])
	mac := hmac.New(sha256.New, s.hmacKey)
	_, _ = mac.Write([]byte(digest))
	return digest, hex.EncodeToString(mac.Sum(nil))
}

func (s *Service) VerifySignature(r Record) bool {
	_, expected := s.sign(r.TenantID, r.ID, r.Name, r.Mode, r.QuotaLimit, r.Version)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(r.Signature)) == 1
}

func (s *Service) nextID(prefix string) string {
	n := s.seq.Add(1)
	return fmt.Sprintf("%s-%d-%d", prefix, time.Now().UTC().UnixNano(), n)
}

func (s *Service) RegisterRoutes(mux *http.ServeMux) {
	h := http.HandlerFunc(s.handle)
	mux.Handle(CanonicalRoute, h)
	mux.Handle(CanonicalRoute+"/", h)
	mux.Handle(AliasRoute, h)
	mux.Handle(AliasRoute+"/", h)
}

func (s *Service) handle(w http.ResponseWriter, r *http.Request) {
	principal, err := s.guard.AuthenticateRequest(r)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized", "feature": FeatureCode})
		return
	}
	required := readRoles
	if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete {
		required = writeRoles
	}
	if !principal.HasRole(required...) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "feature": FeatureCode})
		return
	}
	if ok, _ := s.limiter.Allow(principal.TenantID + ":" + FeatureCode); !ok {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "rate_limit_exceeded", "feature": FeatureCode})
		return
	}

	rel := strings.TrimPrefix(r.URL.Path, CanonicalRoute)
	if rel == r.URL.Path {
		rel = strings.TrimPrefix(r.URL.Path, AliasRoute)
	}
	id := strings.Trim(rel, "/")

	switch {
	case r.Method == http.MethodGet && id == "":
		s.handleList(w, principal.TenantID)
	case r.Method == http.MethodPost && id == "":
		s.handleCreate(w, r, principal.TenantID, principal.ActorID)
	case r.Method == http.MethodPut && id != "":
		s.handleUpdate(w, r, principal.TenantID, principal.ActorID, id)
	case r.Method == http.MethodDelete && id != "":
		s.handleDelete(w, principal.TenantID, principal.ActorID, id)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
	}
}

func (s *Service) handleList(w http.ResponseWriter, tenantID string) {
	var items []Record
	_ = s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(recordsBucket)
		prefix := []byte(tenantID + ":")
		c := b.Cursor()
		for k, v := c.Seek(prefix); k != nil && strings.HasPrefix(string(k), tenantID+":"); k, v = c.Next() {
			var rec Record
			if json.Unmarshal(v, &rec) == nil && rec.DeletedAt == "" {
				items = append(items, rec)
			}
		}
		return nil
	})
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	writeJSON(w, http.StatusOK, map[string]any{
		"feature":    FeatureCode,
		"event_type": CloudEventType,
		"items":      items,
	})
}

func (s *Service) handleCreate(w http.ResponseWriter, r *http.Request, tenantID, actor string) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_body"})
		return
	}
	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idemKey != "" {
		cached, hit, err := s.idem.Lookup(tenantID, FeatureCode, idemKey, body)
		if errors.Is(err, idempotency.ErrConflict) {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "idempotency_payload_mismatch"})
			return
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		if hit {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(cached.StatusCode)
			_, _ = w.Write(cached.ResponseBody)
			return
		}
	}
	var req createReq
	if err := json.Unmarshal(body, &req); err != nil || strings.TrimSpace(req.Name) == "" || !validModes[req.Mode] || req.QuotaLimit < 1 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "validation_failed"})
		return
	}

	degraded := false
	probeCode := ""
	if strings.TrimSpace(req.ProbeURL) != "" {
		pReq, perr := http.NewRequestWithContext(r.Context(), http.MethodGet, strings.TrimSpace(req.ProbeURL), nil)
		if perr != nil {
			degraded = true
			probeCode = ErrCodeProviderUnavailable
		} else if resp, derr := s.httpCli.Do(r.Context(), tenantID, pReq); derr != nil {
			degraded = true
			probeCode = ErrCodeProviderUnavailable
		} else if resp != nil {
			_ = resp.Body.Close()
		}
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	rec := Record{
		ID:                   s.nextID("f04"),
		TenantID:             tenantID,
		Name:                 strings.TrimSpace(req.Name),
		Mode:                 req.Mode,
		QuotaLimit:           req.QuotaLimit,
		AppliedCount:         1,
		ProbeURL:             strings.TrimSpace(req.ProbeURL),
		DegradedFallbackUsed: degraded,
		LastProbeCode:        probeCode,
		Version:              1,
		CreatedBy:            actor,
		UpdatedBy:            actor,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	rec.PayloadDigest, rec.Signature = s.sign(rec.TenantID, rec.ID, rec.Name, rec.Mode, rec.QuotaLimit, rec.Version)

	if err := s.db.Update(func(tx *bbolt.Tx) error {
		raw, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		if err := tx.Bucket(recordsBucket).Put([]byte(tenantID+":"+rec.ID), raw); err != nil {
			return err
		}
		entry := LedgerEntry{
			EntryID:     s.nextID("led"),
			RecordID:    rec.ID,
			TenantID:    tenantID,
			Action:      "create",
			PayloadHash: rec.PayloadDigest,
			ActorID:     actor,
			RecordedAt:  now,
		}
		lraw, err := json.Marshal(entry)
		if err != nil {
			return err
		}
		return tx.Bucket(ledgerBucket).Put([]byte(tenantID+":"+entry.EntryID), lraw)
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	respBytes, _ := json.Marshal(rec)
	if idemKey != "" {
		_ = s.idem.Save(tenantID, FeatureCode, idemKey, body, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(respBytes)
}

func (s *Service) handleUpdate(w http.ResponseWriter, r *http.Request, tenantID, actor, id string) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_body"})
		return
	}
	var req updateReq
	if err := json.Unmarshal(body, &req); err != nil || strings.TrimSpace(req.Name) == "" || !validModes[req.Mode] || req.QuotaLimit < 1 || req.Version < 1 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "validation_failed"})
		return
	}

	var updated Record
	err = s.db.Update(func(tx *bbolt.Tx) error {
		key := []byte(tenantID + ":" + id)
		raw := tx.Bucket(recordsBucket).Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur Record
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != "" {
			return errTombstoned
		}
		if cur.Version != req.Version {
			return errVersionConflict
		}
		cur.Name = strings.TrimSpace(req.Name)
		cur.Mode = req.Mode
		cur.QuotaLimit = req.QuotaLimit
		cur.ProbeURL = strings.TrimSpace(req.ProbeURL)
		cur.Version++
		cur.AppliedCount++
		cur.UpdatedBy = actor
		cur.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
		cur.PayloadDigest, cur.Signature = s.sign(cur.TenantID, cur.ID, cur.Name, cur.Mode, cur.QuotaLimit, cur.Version)
		out, err := json.Marshal(cur)
		if err != nil {
			return err
		}
		if err := tx.Bucket(recordsBucket).Put(key, out); err != nil {
			return err
		}
		updated = cur
		return nil
	})
	switch {
	case errors.Is(err, errNotFound):
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
	case errors.Is(err, errVersionConflict), errors.Is(err, errTombstoned):
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
	case err != nil:
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
	default:
		writeJSON(w, http.StatusOK, updated)
	}
}

func (s *Service) handleDelete(w http.ResponseWriter, tenantID, actor, id string) {
	err := s.db.Update(func(tx *bbolt.Tx) error {
		key := []byte(tenantID + ":" + id)
		raw := tx.Bucket(recordsBucket).Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur Record
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != "" {
			return errTombstoned
		}
		cur.DeletedAt = time.Now().UTC().Format(time.RFC3339Nano)
		cur.DeletedBy = actor
		cur.Version++
		out, err := json.Marshal(cur)
		if err != nil {
			return err
		}
		return tx.Bucket(recordsBucket).Put(key, out)
	})
	switch {
	case errors.Is(err, errNotFound):
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
	case errors.Is(err, errTombstoned):
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
	case err != nil:
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
	default:
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
