package f73_magicdns_discovery

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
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
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/resilienthttp"
)

const (
	FeatureCode                = "R28-F73"
	CloudEventType             = "com.aether.r28.magicdns_internal_service_discovery.v1"
	CanonicalRoute             = "/api/v2/vipro_vpn/magicdns-internal-service-discovery"
	AliasRoute                 = "/api/v2/dns/magicdns-discovery"
	ProviderCode               = "CORE73"
	ErrCodeProviderUnavailable = "CORE73_PROVIDER_UNAVAILABLE"

	maxBodyBytes = 1 << 20
)

var (
	recordsBucket = []byte("f73_magicdns_records")
	readRoles     = []string{"admin", "operator", "viewer", "reader"}
	writeRoles    = []string{"admin", "operator"}
)

var (
	errNotFound        = errors.New("magicdns record not found")
	errVersionConflict = errors.New("optimistic locking version conflict")
	errTombstoned      = errors.New("magicdns record is soft-deleted and cannot be resurrected")
)

type Config struct {
	DB                   *bbolt.DB
	Guard                *auth.Guard
	HMACKey              []byte
	Idempotency          *idempotency.Store
	Limiter              *ratelimit.Limiter
	HTTPClient           *resilienthttp.Client
	AllowLoopbackForTest bool
	Now                  func() time.Time
}

type Service struct {
	db                   *bbolt.DB
	guard                *auth.Guard
	hmacKey              []byte
	idem                 *idempotency.Store
	limiter              *ratelimit.Limiter
	client               *resilienthttp.Client
	allowLoopbackForTest bool
	now                  func() time.Time
	seq                  atomic.Uint64
}

type MagicDNSRecord struct {
	ID                   string     `json:"id"`
	TenantID             string     `json:"tenant_id"`
	ServiceName          string     `json:"service_name"`
	ZoneSuffix           string     `json:"zone_suffix"`
	RecordType           string     `json:"record_type"`
	TTLSeconds           int        `json:"ttl_seconds"`
	ResolverProbeURL     string     `json:"resolver_probe_url,omitempty"`
	ZoneDigest           string     `json:"zone_digest"`
	ZoneSignature        string     `json:"zone_signature"`
	DegradedFallbackUsed bool       `json:"degraded_fallback_used"`
	LastProbeCode        string     `json:"last_probe_code,omitempty"`
	LastProbeAt          *time.Time `json:"last_probe_at,omitempty"`
	Version              int        `json:"version"`
	CreatedBy            string     `json:"created_by"`
	UpdatedBy            string     `json:"updated_by"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
	DeletedAt            *time.Time `json:"deleted_at,omitempty"`
	DeletedBy            string     `json:"deleted_by,omitempty"`
}

type createRecordRequest struct {
	ID               string `json:"id,omitempty"`
	ServiceName      string `json:"service_name"`
	ZoneSuffix       string `json:"zone_suffix"`
	RecordType       string `json:"record_type"`
	TTLSeconds       int    `json:"ttl_seconds"`
	ResolverProbeURL string `json:"resolver_probe_url,omitempty"`
}

type patchRecordRequest struct {
	Version          *int    `json:"version"`
	ServiceName      *string `json:"service_name,omitempty"`
	ZoneSuffix       *string `json:"zone_suffix,omitempty"`
	RecordType       *string `json:"record_type,omitempty"`
	TTLSeconds       *int    `json:"ttl_seconds,omitempty"`
	ResolverProbeURL *string `json:"resolver_probe_url,omitempty"`
}

type probeResponse struct {
	RecordID             string         `json:"record_id"`
	TenantID             string         `json:"tenant_id"`
	DegradedFallbackUsed bool           `json:"degraded_fallback_used"`
	FallbackCode         string         `json:"fallback_code,omitempty"`
	ProbeStatus          int            `json:"probe_status,omitempty"`
	Record               MagicDNSRecord `json:"record"`
}

func NewService(cfg Config) (*Service, error) {
	if cfg.DB == nil {
		return nil, errors.New("bbolt db is required")
	}
	if cfg.Guard == nil {
		return nil, errors.New("auth guard is required")
	}
	if len(cfg.HMACKey) != 32 {
		return nil, errors.New("hmac key must be 32 bytes")
	}
	if err := cfg.DB.Update(func(tx *bbolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(recordsBucket)
		return err
	}); err != nil {
		return nil, fmt.Errorf("f73: init bucket: %w", err)
	}
	idem := cfg.Idempotency
	if idem == nil {
		var err error
		idem, err = idempotency.NewStore(cfg.DB)
		if err != nil {
			return nil, fmt.Errorf("f73: init idempotency: %w", err)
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
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &Service{
		db:                   cfg.DB,
		guard:                cfg.Guard,
		hmacKey:              append([]byte(nil), cfg.HMACKey...),
		idem:                 idem,
		limiter:              limiter,
		client:               client,
		allowLoopbackForTest: cfg.AllowLoopbackForTest,
		now:                  nowFn,
	}, nil
}

func ValidateZoneSuffix(zoneSuffix string) (string, error) {
	z := strings.ToLower(strings.TrimSpace(zoneSuffix))
	switch z {
	case "mesh.internal", "corp.local", "svc.vpn":
		return z, nil
	default:
		return "", errors.New("zone_suffix must be one of: mesh.internal, corp.local, svc.vpn")
	}
}

func ValidateRecordType(recordType string) (string, error) {
	rt := strings.ToUpper(strings.TrimSpace(recordType))
	switch rt {
	case "A", "AAAA", "SRV", "TXT":
		return rt, nil
	default:
		return "", errors.New("record_type must be one of: A, AAAA, SRV, TXT")
	}
}

func ValidateRecordConfig(zoneSuffix, recordType string, ttlSeconds int) (string, string, error) {
	z, err := ValidateZoneSuffix(zoneSuffix)
	if err != nil {
		return "", "", err
	}
	rt, err := ValidateRecordType(recordType)
	if err != nil {
		return "", "", err
	}
	if ttlSeconds < 10 || ttlSeconds > 86400 {
		return "", "", errors.New("ttl_seconds must be between 10 and 86400")
	}
	return z, rt, nil
}

func (s *Service) VerifyZoneSignature(rec MagicDNSRecord) bool {
	digest := computeZoneDigest(rec)
	if subtle.ConstantTimeCompare([]byte(digest), []byte(rec.ZoneDigest)) != 1 {
		return false
	}
	mac := hmac.New(sha256.New, s.hmacKey)
	_, _ = mac.Write([]byte(digest))
	expected := hex.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(expected), []byte(rec.ZoneSignature)) == 1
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
	case len(parts) == 2 && parts[1] == "probe" && r.Method == http.MethodPost:
		s.handleProbe(w, r, p, parts[0])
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
		rec, found, err := s.idem.Lookup(p.TenantID, "f73:create", idemKey, rawBody)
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

	var req createRecordRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	req.ServiceName = strings.TrimSpace(req.ServiceName)
	if req.ServiceName == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "service_name is required")
		return
	}
	zoneSuffix, recordType, err := ValidateRecordConfig(req.ZoneSuffix, req.RecordType, req.TTLSeconds)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_CONFIG", err.Error())
		return
	}
	probeURL := strings.TrimSpace(req.ResolverProbeURL)
	if probeURL != "" {
		if err := validateProbeURL(probeURL, s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	now := s.now()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("dns-%d-%d", now.Unix(), s.seq.Add(1))
	}
	rec := MagicDNSRecord{
		ID:               id,
		TenantID:         p.TenantID,
		ServiceName:      req.ServiceName,
		ZoneSuffix:       zoneSuffix,
		RecordType:       recordType,
		TTLSeconds:       req.TTLSeconds,
		ResolverProbeURL: probeURL,
		Version:          1,
		CreatedBy:        p.ActorID,
		UpdatedBy:        p.ActorID,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	s.signRecord(&rec)

	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(recordsBucket)
		if raw := b.Get(key); raw != nil {
			var existing MagicDNSRecord
			if json.Unmarshal(raw, &existing) == nil && existing.DeletedAt != nil {
				return errTombstoned
			}
			return errors.New("magicdns record already exists")
		}
		buf, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		return b.Put(key, buf)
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
		_ = s.idem.Save(p.TenantID, "f73:create", idemKey, rawBody, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) handleList(w http.ResponseWriter, _ *http.Request, p auth.Principal) {
	items := make([]MagicDNSRecord, 0)
	prefix := p.TenantID + ":"
	_ = s.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(recordsBucket).ForEach(func(k, v []byte) error {
			if !strings.HasPrefix(string(k), prefix) {
				return nil
			}
			var rec MagicDNSRecord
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
	var req patchRecordRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	if req.Version == nil || *req.Version < 1 {
		auth.WriteJSONError(w, http.StatusBadRequest, "VERSION_REQUIRED", "positive version is required")
		return
	}
	var nextZoneSuffix string
	if req.ZoneSuffix != nil {
		var err error
		nextZoneSuffix, err = ValidateZoneSuffix(*req.ZoneSuffix)
		if err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_CONFIG", err.Error())
			return
		}
	}
	var nextRecordType string
	if req.RecordType != nil {
		var err error
		nextRecordType, err = ValidateRecordType(*req.RecordType)
		if err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_CONFIG", err.Error())
			return
		}
	}
	if req.TTLSeconds != nil && (*req.TTLSeconds < 10 || *req.TTLSeconds > 86400) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_CONFIG", "ttl_seconds must be between 10 and 86400")
		return
	}
	if req.ResolverProbeURL != nil && strings.TrimSpace(*req.ResolverProbeURL) != "" {
		if err := validateProbeURL(strings.TrimSpace(*req.ResolverProbeURL), s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	var updated MagicDNSRecord
	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(recordsBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur MagicDNSRecord
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		if cur.Version != *req.Version {
			return errVersionConflict
		}
		if req.ServiceName != nil && strings.TrimSpace(*req.ServiceName) != "" {
			cur.ServiceName = strings.TrimSpace(*req.ServiceName)
		}
		if req.ZoneSuffix != nil {
			cur.ZoneSuffix = nextZoneSuffix
		}
		if req.RecordType != nil {
			cur.RecordType = nextRecordType
		}
		if req.TTLSeconds != nil {
			cur.TTLSeconds = *req.TTLSeconds
		}
		if req.ResolverProbeURL != nil {
			cur.ResolverProbeURL = strings.TrimSpace(*req.ResolverProbeURL)
		}
		cur.Version++
		cur.UpdatedBy = p.ActorID
		cur.UpdatedAt = s.now()
		s.signRecord(&cur)
		buf, err := json.Marshal(cur)
		if err != nil {
			return err
		}
		if err := b.Put(key, buf); err != nil {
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
	var version int
	err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(recordsBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur MagicDNSRecord
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		now := s.now()
		cur.DeletedAt = &now
		cur.DeletedBy = p.ActorID
		cur.UpdatedAt = now
		cur.UpdatedBy = p.ActorID
		cur.Version++
		version = cur.Version
		buf, err := json.Marshal(cur)
		if err != nil {
			return err
		}
		return b.Put(key, buf)
	})
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	resp, _ := json.Marshal(map[string]any{"id": id, "deleted": true, "version": version})
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handleProbe(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	rec, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	degraded := false
	fallbackCode := ""
	probeStatus := 0

	if rec.ResolverProbeURL == "" {
		degraded = true
		fallbackCode = ErrCodeProviderUnavailable
	} else {
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, rec.ResolverProbeURL, nil)
		if err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
		resp, doErr := s.client.Do(r.Context(), p.TenantID, req)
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
	key := compositeKey(p.TenantID, id)
	_ = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(recordsBucket)
		raw := b.Get(key)
		if raw == nil {
			return nil
		}
		var cur MagicDNSRecord
		if json.Unmarshal(raw, &cur) != nil || cur.DeletedAt != nil {
			return nil
		}
		cur.DegradedFallbackUsed = degraded
		cur.LastProbeCode = fallbackCode
		cur.LastProbeAt = &now
		cur.Version++
		cur.UpdatedAt = now
		cur.UpdatedBy = p.ActorID
		s.signRecord(&cur)
		if buf, mErr := json.Marshal(cur); mErr == nil {
			_ = b.Put(key, buf)
			rec = cur
		}
		return nil
	})

	out, _ := json.Marshal(probeResponse{
		RecordID:             rec.ID,
		TenantID:             p.TenantID,
		DegradedFallbackUsed: degraded,
		FallbackCode:         fallbackCode,
		ProbeStatus:          probeStatus,
		Record:               rec,
	})
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Service) loadActive(tenantID, id string) (MagicDNSRecord, error) {
	var rec MagicDNSRecord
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

func (s *Service) signRecord(rec *MagicDNSRecord) {
	digest := computeZoneDigest(*rec)
	rec.ZoneDigest = digest
	mac := hmac.New(sha256.New, s.hmacKey)
	_, _ = mac.Write([]byte(digest))
	rec.ZoneSignature = hex.EncodeToString(mac.Sum(nil))
}

func computeZoneDigest(rec MagicDNSRecord) string {
	canonical := fmt.Sprintf("%s|%s|%s|%s|%s|%d|%d",
		rec.TenantID, rec.ID, rec.ServiceName, rec.ZoneSuffix, rec.RecordType, rec.TTLSeconds, rec.Version)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

func compositeKey(tenantID, id string) []byte {
	return []byte(tenantID + ":" + id)
}

func validateProbeURL(raw string, allowLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("resolver_probe_url must be a valid http or https URL")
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
	data, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBodyBytes {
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
