package f44_device_posture

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"go.etcd.io/bbolt"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/resilienthttp"
)

const (
	FeatureCode                = "R28-F44"
	CloudEventType             = "com.aether.r28.continuous_device_posture_edr_gate.v1"
	CanonicalRoute             = "/api/v2/vipro_vpn/continuous-device-posture-edr-gate"
	AliasRoute                 = "/api/v2/ztna/device-posture"
	ProviderCode               = "CORE44"
	ErrCodeProviderUnavailable = "CORE44_PROVIDER_UNAVAILABLE"

	GateCompliant   = "compliant"
	GateGraceWarn   = "grace_warn"
	GateQuarantined = "quarantined"

	ProviderCrowdStrike = "crowdstrike"
	ProviderSentinelOne = "sentinelone"
	ProviderOsquery     = "osquery"
	ProviderLocal       = "local"

	DefaultGracePeriod  = 15 * time.Minute
	maxRequestBodyBytes = 1 << 20
)

var (
	recordsBucket = []byte("f44_device_posture")
	eventsBucket  = []byte("f44_posture_events")
	readRoles     = []string{"admin", "operator", "viewer", "reader"}
	writeRoles    = []string{"admin", "operator"}
)

var (
	errNotFound        = errors.New("device posture record not found")
	errVersionConflict = errors.New("optimistic locking version conflict")
	errTombstoned      = errors.New("device posture record is soft-deleted and cannot be resurrected")
)

type Config struct {
	DB                   *bbolt.DB
	Guard                *auth.Guard
	SigningPrivateKey    ed25519.PrivateKey
	Idempotency          *idempotency.Store
	Limiter              *ratelimit.Limiter
	HTTPClient           *resilienthttp.Client
	AllowLoopbackForTest bool
	GracePeriod          time.Duration
	Now                  func() time.Time
}

type Service struct {
	db                   *bbolt.DB
	guard                *auth.Guard
	privKey              ed25519.PrivateKey
	pubKey               ed25519.PublicKey
	idem                 *idempotency.Store
	limiter              *ratelimit.Limiter
	client               *resilienthttp.Client
	allowLoopbackForTest bool
	gracePeriod          time.Duration
	now                  func() time.Time
	seq                  atomic.Uint64
}

// DevicePostureRecord stores zero-PII posture state and Ed25519-signed gate verdict.
type DevicePostureRecord struct {
	ID                   string     `json:"id"`
	TenantID             string     `json:"tenant_id"`
	PostureHash          string     `json:"posture_hash"`
	TPMAttested          bool       `json:"tpm_attested"`
	DiskEncrypted        bool       `json:"disk_encrypted"`
	EDRProvider          string     `json:"edr_provider"`
	EDREndpointURL       string     `json:"edr_endpoint_url,omitempty"`
	GateState            string     `json:"gate_state"`
	VerdictDigest        string     `json:"verdict_digest"`
	VerdictSignature     string     `json:"verdict_signature"`
	DegradedFallbackUsed bool       `json:"degraded_fallback_used"`
	LastProbeCode        string     `json:"last_probe_code,omitempty"`
	LastProbeAt          *time.Time `json:"last_probe_at,omitempty"`
	GracePeriodUntil     *time.Time `json:"grace_period_until,omitempty"`
	Version              int        `json:"version"`
	CreatedBy            string     `json:"created_by"`
	UpdatedBy            string     `json:"updated_by"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
	DeletedAt            *time.Time `json:"deleted_at,omitempty"`
	DeletedBy            string     `json:"deleted_by,omitempty"`
}

// PostureEvent records an append-only CloudEvent-aligned audit entry in f44_posture_events.
type PostureEvent struct {
	ID          string    `json:"id"`
	Type        string    `json:"type"`
	TenantID    string    `json:"tenant_id"`
	RecordID    string    `json:"record_id"`
	Action      string    `json:"action"`
	GateState   string    `json:"gate_state"`
	PostureHash string    `json:"posture_hash"`
	ActorID     string    `json:"actor_id"`
	CreatedAt   time.Time `json:"created_at"`
}

type createPostureRequest struct {
	ID             string `json:"id,omitempty"`
	PostureHash    string `json:"posture_hash,omitempty"`
	TPMAttested    bool   `json:"tpm_attested"`
	DiskEncrypted  bool   `json:"disk_encrypted"`
	EDRProvider    string `json:"edr_provider"`
	EDREndpointURL string `json:"edr_endpoint_url,omitempty"`
}

type patchPostureRequest struct {
	Version        *int    `json:"version"`
	PostureHash    *string `json:"posture_hash,omitempty"`
	TPMAttested    *bool   `json:"tpm_attested,omitempty"`
	DiskEncrypted  *bool   `json:"disk_encrypted,omitempty"`
	EDRProvider    *string `json:"edr_provider,omitempty"`
	EDREndpointURL *string `json:"edr_endpoint_url,omitempty"`
	GateState      *string `json:"gate_state,omitempty"`
}

type evaluateResponse struct {
	RecordID             string              `json:"record_id"`
	TenantID             string              `json:"tenant_id"`
	GateState            string              `json:"gate_state"`
	DegradedFallbackUsed bool                `json:"degraded_fallback_used"`
	FallbackCode         string              `json:"fallback_code,omitempty"`
	GracePeriodUntil     *time.Time          `json:"grace_period_until,omitempty"`
	ProbeStatus          int                 `json:"probe_status,omitempty"`
	Record               DevicePostureRecord `json:"record"`
}

func NewService(cfg Config) (*Service, error) {
	if cfg.DB == nil {
		return nil, errors.New("bbolt db is required")
	}
	if cfg.Guard == nil {
		return nil, errors.New("auth guard is required")
	}
	priv := cfg.SigningPrivateKey
	var pub ed25519.PublicKey
	if len(priv) == 0 {
		var err error
		pub, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("f44: generate ed25519 key: %w", err)
		}
	} else {
		if len(priv) != ed25519.PrivateKeySize {
			return nil, errors.New("signing private key must be 64-byte Ed25519 key")
		}
		pub = priv.Public().(ed25519.PublicKey)
	}

	if err := cfg.DB.Update(func(tx *bbolt.Tx) error {
		if _, err := tx.CreateBucketIfNotExists(recordsBucket); err != nil {
			return err
		}
		_, err := tx.CreateBucketIfNotExists(eventsBucket)
		return err
	}); err != nil {
		return nil, fmt.Errorf("f44: init buckets: %w", err)
	}

	idem := cfg.Idempotency
	if idem == nil {
		var err error
		idem, err = idempotency.NewStore(cfg.DB)
		if err != nil {
			return nil, fmt.Errorf("f44: init idempotency: %w", err)
		}
	}
	limiter := cfg.Limiter
	if limiter == nil {
		limiter = ratelimit.NewLimiter(20, 40)
	}
	client := cfg.HTTPClient
	if client == nil {
		client = resilienthttp.NewClient(resilienthttp.Config{
			ProviderCode:         ProviderCode,
			ConnectTimeout:       1500 * time.Millisecond,
			RequestTimeout:       5 * time.Second,
			MaxRetries:           3,
			FailureLimit:         5,
			Window:               30 * time.Second,
			BaseBackoff:          30 * time.Millisecond,
			AllowLoopbackForTest: cfg.AllowLoopbackForTest,
		})
	}
	gracePeriod := cfg.GracePeriod
	if gracePeriod <= 0 {
		gracePeriod = DefaultGracePeriod
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	return &Service{
		db:                   cfg.DB,
		guard:                cfg.Guard,
		privKey:              priv,
		pubKey:               pub,
		idem:                 idem,
		limiter:              limiter,
		client:               client,
		allowLoopbackForTest: cfg.AllowLoopbackForTest,
		gracePeriod:          gracePeriod,
		now:                  nowFn,
	}, nil
}

func (s *Service) PublicKey() ed25519.PublicKey {
	return s.pubKey
}

func (s *Service) VerifyVerdictSignature(rec DevicePostureRecord) bool {
	digest := computeVerdictDigest(rec)
	if digest != rec.VerdictDigest {
		return false
	}
	return crypto.VerifyEd25519(s.pubKey, []byte(digest), rec.VerdictSignature)
}

func (s *Service) RegisterRoutes(mux *http.ServeMux) {
	h := s.Handler()
	mux.Handle(CanonicalRoute, h)
	mux.Handle(CanonicalRoute+"/", h)
	mux.Handle(AliasRoute, h)
	mux.Handle(AliasRoute+"/", h)
}

func (s *Service) Handler() http.Handler {
	readHandler := s.guard.Middleware(readRoles, http.HandlerFunc(s.handleAuthorized))
	writeHandler := s.guard.Middleware(writeRoles, http.HandlerFunc(s.handleAuthorized))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			readHandler.ServeHTTP(w, r)
		case http.MethodPost, http.MethodPatch, http.MethodDelete:
			writeHandler.ServeHTTP(w, r)
		default:
			auth.WriteJSONError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		}
	})
}

func (s *Service) handleAuthorized(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok || strings.TrimSpace(p.TenantID) == "" || strings.TrimSpace(p.ActorID) == "" {
		auth.WriteJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authenticated principal")
		return
	}
	if allowed, retryAfter := s.limiter.Allow(p.TenantID); !allowed {
		secs := int(retryAfter.Seconds())
		if secs < 1 {
			secs = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		auth.WriteJSONError(w, http.StatusTooManyRequests, "RATE_LIMITED", "tenant rate limit exceeded")
		return
	}

	parts := splitRelPath(r.URL.Path)
	switch {
	case len(parts) == 0 && r.Method == http.MethodPost:
		s.handleCreate(w, r, p)
	case len(parts) == 0 && r.Method == http.MethodGet:
		s.handleList(w, r, p)
	case len(parts) == 1 && r.Method == http.MethodGet:
		s.handleGet(w, r, p, parts[0])
	case len(parts) == 1 && r.Method == http.MethodPatch:
		s.handlePatch(w, r, p, parts[0])
	case len(parts) == 1 && r.Method == http.MethodDelete:
		s.handleDelete(w, r, p, parts[0])
	case len(parts) == 2 && parts[1] == "evaluate" && r.Method == http.MethodPost:
		s.handleEvaluate(w, r, p, parts[0])
	default:
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", "route not found")
	}
}

func (s *Service) handleCreate(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	rawBody, err := readBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idemKey != "" {
		rec, found, err := s.idem.Lookup(p.TenantID, "f44:create", idemKey, rawBody)
		if err != nil {
			auth.WriteJSONError(w, http.StatusConflict, "IDEMPOTENCY_CONFLICT", err.Error())
			return
		}
		if found {
			w.Header().Set("X-Idempotency-Replay", "true")
			writeRawJSON(w, rec.StatusCode, rec.ResponseBody)
			return
		}
	}

	var req createPostureRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	provider := strings.ToLower(strings.TrimSpace(req.EDRProvider))
	if !isValidProvider(provider) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROVIDER", "edr_provider must be crowdstrike, sentinelone, osquery, or local")
		return
	}
	endpoint := strings.TrimSpace(req.EDREndpointURL)
	if endpoint != "" {
		if err := validateEndpointURL(endpoint, s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_ENDPOINT", err.Error())
			return
		}
	}

	now := s.now()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("pos-%d-%d", now.Unix(), s.seq.Add(1))
	}
	postureHash := normalizePostureHash(req.PostureHash, p.TenantID, id, provider, req.TPMAttested, req.DiskEncrypted)
	gateState := deriveGateState(req.TPMAttested, req.DiskEncrypted)

	rec := DevicePostureRecord{
		ID:             id,
		TenantID:       p.TenantID,
		PostureHash:    postureHash,
		TPMAttested:    req.TPMAttested,
		DiskEncrypted:  req.DiskEncrypted,
		EDRProvider:    provider,
		EDREndpointURL: endpoint,
		GateState:      gateState,
		Version:        1,
		CreatedBy:      p.ActorID,
		UpdatedBy:      p.ActorID,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	s.signRecord(&rec)

	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(recordsBucket)
		if raw := b.Get(key); raw != nil {
			var existing DevicePostureRecord
			if json.Unmarshal(raw, &existing) == nil && existing.DeletedAt != nil {
				return errTombstoned
			}
			return errors.New("device posture record already exists")
		}
		buf, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		if err := b.Put(key, buf); err != nil {
			return err
		}
		return s.appendEventTx(tx, rec, "created", p.ActorID, now)
	})
	if err != nil {
		if errors.Is(err, errTombstoned) {
			auth.WriteJSONError(w, http.StatusConflict, "RECORD_TOMBSTONED", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusConflict, "RECORD_EXISTS", err.Error())
		return
	}

	respBytes, _ := json.Marshal(rec)
	if idemKey != "" {
		_ = s.idem.Save(p.TenantID, "f44:create", idemKey, rawBody, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) handleList(w http.ResponseWriter, _ *http.Request, p auth.Principal) {
	items := make([]DevicePostureRecord, 0)
	prefix := p.TenantID + ":"
	_ = s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(recordsBucket)
		return b.ForEach(func(k, v []byte) error {
			if !strings.HasPrefix(string(k), prefix) {
				return nil
			}
			var rec DevicePostureRecord
			if json.Unmarshal(v, &rec) == nil && rec.DeletedAt == nil {
				items = append(items, rec)
			}
			return nil
		})
	})
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	resp, _ := json.Marshal(map[string]any{"items": items, "count": len(items)})
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handleGet(w http.ResponseWriter, _ *http.Request, p auth.Principal, id string) {
	rec, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	resp, _ := json.Marshal(rec)
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handlePatch(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	rawBody, err := readBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	var req patchPostureRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	if req.Version == nil || *req.Version < 1 {
		auth.WriteJSONError(w, http.StatusBadRequest, "VERSION_REQUIRED", "positive version is required for optimistic locking")
		return
	}
	if req.EDRProvider != nil && !isValidProvider(strings.ToLower(strings.TrimSpace(*req.EDRProvider))) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROVIDER", "edr_provider must be crowdstrike, sentinelone, osquery, or local")
		return
	}
	if req.EDREndpointURL != nil {
		ep := strings.TrimSpace(*req.EDREndpointURL)
		if ep != "" {
			if err := validateEndpointURL(ep, s.allowLoopbackForTest); err != nil {
				auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_ENDPOINT", err.Error())
				return
			}
		}
	}
	if req.GateState != nil && !isValidGateState(*req.GateState) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_STATE", "gate_state must be compliant, grace_warn, or quarantined")
		return
	}

	var updated DevicePostureRecord
	key := compositeKey(p.TenantID, id)
	now := s.now()
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(recordsBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur DevicePostureRecord
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		if cur.Version != *req.Version {
			return errVersionConflict
		}
		if req.TPMAttested != nil {
			cur.TPMAttested = *req.TPMAttested
		}
		if req.DiskEncrypted != nil {
			cur.DiskEncrypted = *req.DiskEncrypted
		}
		if req.EDRProvider != nil {
			cur.EDRProvider = strings.ToLower(strings.TrimSpace(*req.EDRProvider))
		}
		if req.EDREndpointURL != nil {
			cur.EDREndpointURL = strings.TrimSpace(*req.EDREndpointURL)
		}
		if req.PostureHash != nil && strings.TrimSpace(*req.PostureHash) != "" {
			cur.PostureHash = normalizePostureHash(*req.PostureHash, cur.TenantID, cur.ID, cur.EDRProvider, cur.TPMAttested, cur.DiskEncrypted)
		}
		if req.GateState != nil {
			cur.GateState = *req.GateState
		}
		cur.Version++
		cur.UpdatedBy = p.ActorID
		cur.UpdatedAt = now
		s.signRecord(&cur)
		buf, err := json.Marshal(cur)
		if err != nil {
			return err
		}
		if err := b.Put(key, buf); err != nil {
			return err
		}
		if err := s.appendEventTx(tx, cur, "updated", p.ActorID, now); err != nil {
			return err
		}
		updated = cur
		return nil
	})
	if err != nil {
		if errors.Is(err, errNotFound) {
			auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
			return
		}
		if errors.Is(err, errVersionConflict) {
			auth.WriteJSONError(w, http.StatusConflict, "VERSION_CONFLICT", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusInternalServerError, "STORAGE_ERROR", err.Error())
		return
	}
	resp, _ := json.Marshal(updated)
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handleDelete(w http.ResponseWriter, _ *http.Request, p auth.Principal, id string) {
	key := compositeKey(p.TenantID, id)
	var deleted DevicePostureRecord
	now := s.now()
	err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(recordsBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur DevicePostureRecord
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		cur.GateState = GateQuarantined
		cur.DeletedAt = &now
		cur.DeletedBy = p.ActorID
		cur.UpdatedAt = now
		cur.UpdatedBy = p.ActorID
		cur.Version++
		s.signRecord(&cur)
		buf, err := json.Marshal(cur)
		if err != nil {
			return err
		}
		if err := b.Put(key, buf); err != nil {
			return err
		}
		if err := s.appendEventTx(tx, cur, "deleted", p.ActorID, now); err != nil {
			return err
		}
		deleted = cur
		return nil
	})
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	resp, _ := json.Marshal(map[string]any{"id": deleted.ID, "deleted": true, "version": deleted.Version})
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handleEvaluate(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	rec, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}

	degraded := false
	fallbackCode := ""
	probeStatus := 0

	if rec.EDREndpointURL != "" {
		if err := validateEndpointURL(rec.EDREndpointURL, s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_ENDPOINT", err.Error())
			return
		}
		probeReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, rec.EDREndpointURL, nil)
		if err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_ENDPOINT", err.Error())
			return
		}
		probeReq.Header.Set("X-Posture-Hash", rec.PostureHash)
		probeReq.Header.Set("X-Verdict-Digest", rec.VerdictDigest)
		probeReq.Header.Set("X-Verdict-Signature", rec.VerdictSignature)

		resp, doErr := s.client.Do(r.Context(), p.TenantID, probeReq)
		if doErr != nil {
			degraded = true
			fallbackCode = ErrCodeProviderUnavailable
		} else {
			probeStatus = resp.StatusCode
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
				degraded = true
				fallbackCode = ErrCodeProviderUnavailable
			}
		}
	}

	now := s.now()
	var graceUntil *time.Time
	key := compositeKey(p.TenantID, id)
	_ = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(recordsBucket)
		raw := b.Get(key)
		if raw == nil {
			return nil
		}
		var cur DevicePostureRecord
		if json.Unmarshal(raw, &cur) != nil || cur.DeletedAt != nil {
			return nil
		}
		cur.DegradedFallbackUsed = degraded
		cur.LastProbeCode = fallbackCode
		cur.LastProbeAt = &now
		if degraded {
			gu := now.Add(s.gracePeriod)
			graceUntil = &gu
			cur.GracePeriodUntil = graceUntil
			cur.GateState = GateGraceWarn
		} else {
			cur.GracePeriodUntil = nil
			cur.GateState = deriveGateState(cur.TPMAttested, cur.DiskEncrypted)
		}
		cur.Version++
		cur.UpdatedAt = now
		cur.UpdatedBy = p.ActorID
		s.signRecord(&cur)
		if buf, mErr := json.Marshal(cur); mErr == nil {
			_ = b.Put(key, buf)
			_ = s.appendEventTx(tx, cur, "evaluated", p.ActorID, now)
			rec = cur
		}
		return nil
	})

	out, _ := json.Marshal(evaluateResponse{
		RecordID:             rec.ID,
		TenantID:             p.TenantID,
		GateState:            rec.GateState,
		DegradedFallbackUsed: degraded,
		FallbackCode:         fallbackCode,
		GracePeriodUntil:     graceUntil,
		ProbeStatus:          probeStatus,
		Record:               rec,
	})
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Service) appendEventTx(tx *bbolt.Tx, rec DevicePostureRecord, action, actorID string, now time.Time) error {
	ev := PostureEvent{
		ID:          fmt.Sprintf("evt-%d-%d", now.UnixNano(), s.seq.Add(1)),
		Type:        CloudEventType,
		TenantID:    rec.TenantID,
		RecordID:    rec.ID,
		Action:      action,
		GateState:   rec.GateState,
		PostureHash: rec.PostureHash,
		ActorID:     actorID,
		CreatedAt:   now,
	}
	buf, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	key := []byte(fmt.Sprintf("%s:%s:%s", rec.TenantID, rec.ID, ev.ID))
	return tx.Bucket(eventsBucket).Put(key, buf)
}

func (s *Service) loadActive(tenantID, id string) (DevicePostureRecord, error) {
	var rec DevicePostureRecord
	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(recordsBucket).Get(compositeKey(tenantID, id))
		if raw == nil {
			return errNotFound
		}
		if err := json.Unmarshal(raw, &rec); err != nil {
			return err
		}
		if rec.DeletedAt != nil {
			return errNotFound
		}
		return nil
	})
	return rec, err
}

func (s *Service) signRecord(rec *DevicePostureRecord) {
	digest := computeVerdictDigest(*rec)
	rec.VerdictDigest = digest
	rec.VerdictSignature = crypto.SignEd25519(s.privKey, []byte(digest))
}

func computeVerdictDigest(rec DevicePostureRecord) string {
	canonical := fmt.Sprintf("%s|%s|%s|%t|%t|%s|%s|%d",
		rec.TenantID, rec.ID, rec.PostureHash, rec.TPMAttested, rec.DiskEncrypted,
		rec.EDRProvider, rec.GateState, rec.Version)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

func normalizePostureHash(provided, tenantID, id, provider string, tpm, disk bool) string {
	trimmed := strings.ToLower(strings.TrimSpace(provided))
	if len(trimmed) == 64 {
		if _, err := hex.DecodeString(trimmed); err == nil {
			return trimmed
		}
	}
	seed := fmt.Sprintf("%s|%s|%s|%t|%t|%s", tenantID, id, provider, tpm, disk, trimmed)
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}

func deriveGateState(tpmAttested, diskEncrypted bool) string {
	if tpmAttested && diskEncrypted {
		return GateCompliant
	}
	return GateQuarantined
}

func isValidProvider(p string) bool {
	switch p {
	case ProviderCrowdStrike, ProviderSentinelOne, ProviderOsquery, ProviderLocal:
		return true
	default:
		return false
	}
}

func isValidGateState(s string) bool {
	switch s {
	case GateCompliant, GateGraceWarn, GateQuarantined:
		return true
	default:
		return false
	}
}

func compositeKey(tenantID, id string) []byte {
	return []byte(tenantID + ":" + id)
}

func validateEndpointURL(raw string, allowLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("edr_endpoint_url must be a valid http or https URL")
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") && !allowLoopback {
		return errors.New("SSRF blocked: localhost is not permitted")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsPrivate() {
			return errors.New("SSRF blocked: private or link-local IP is not permitted")
		}
		if ip.IsLoopback() && !allowLoopback {
			return errors.New("SSRF blocked: loopback IP is not permitted")
		}
	}
	return nil
}

func splitRelPath(fullPath string) []string {
	rel := fullPath
	for _, pfx := range []string{CanonicalRoute, AliasRoute} {
		if strings.HasPrefix(fullPath, pfx) {
			rel = strings.TrimPrefix(fullPath, pfx)
			break
		}
	}
	rel = strings.Trim(rel, "/")
	if rel == "" {
		return nil
	}
	return strings.Split(rel, "/")
}

func readBody(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, errors.New("empty request body")
	}
	defer r.Body.Close()
	data, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxRequestBodyBytes {
		return nil, errors.New("request body too large")
	}
	return data, nil
}

func writeRawJSON(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
