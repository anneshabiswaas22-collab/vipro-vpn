package f55_split_tunnel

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
	FeatureCode                = "R28-F55"
	CloudEventType             = "com.aether.r28.per_app_split_tunneling_desktop_mobile.v1"
	CanonicalRoute             = "/api/v2/vipro_vpn/per-app-split-tunneling-desktop-mobile"
	AliasRoute                 = "/api/v2/routing/split-tunnel"
	ProviderCode               = "CORE55"
	ErrCodeProviderUnavailable = "CORE55_PROVIDER_UNAVAILABLE"

	PlatformMacOS   = "macos"
	PlatformWindows = "windows"
	PlatformLinux   = "linux"
	PlatformIOS     = "ios"
	PlatformAndroid = "android"

	ModeInclude = "include"
	ModeExclude = "exclude"

	maxBodyBytes = 1 << 20
)

var (
	rulesetsBucket = []byte("f55_split_tunnel_rulesets")
	readRoles      = []string{"admin", "operator", "viewer", "reader"}
	writeRoles     = []string{"admin", "operator"}
)

var (
	errNotFound        = errors.New("split tunnel ruleset not found")
	errVersionConflict = errors.New("optimistic locking version conflict")
	errTombstoned      = errors.New("split tunnel ruleset is soft-deleted and cannot be resurrected")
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

type SplitTunnelRuleset struct {
	ID                   string     `json:"id"`
	TenantID             string     `json:"tenant_id"`
	ProfileName          string     `json:"profile_name"`
	Platform             string     `json:"platform"`
	Mode                 string     `json:"mode"`
	AppIdentifiers       []string   `json:"app_identifiers"`
	BypassCIDRs          []string   `json:"bypass_cidrs"`
	SyncPushURL          string     `json:"sync_push_url,omitempty"`
	RulesetDigest        string     `json:"ruleset_digest"`
	RulesetSignature     string     `json:"ruleset_signature"`
	DegradedFallbackUsed bool       `json:"degraded_fallback_used"`
	LastSyncCode         string     `json:"last_sync_code,omitempty"`
	LastSyncAt           *time.Time `json:"last_sync_at,omitempty"`
	Version              int        `json:"version"`
	CreatedBy            string     `json:"created_by"`
	UpdatedBy            string     `json:"updated_by"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
	DeletedAt            *time.Time `json:"deleted_at,omitempty"`
	DeletedBy            string     `json:"deleted_by,omitempty"`
}

type createRulesetRequest struct {
	ID             string   `json:"id,omitempty"`
	ProfileName    string   `json:"profile_name"`
	Platform       string   `json:"platform"`
	Mode           string   `json:"mode"`
	AppIdentifiers []string `json:"app_identifiers"`
	BypassCIDRs    []string `json:"bypass_cidrs,omitempty"`
	SyncPushURL    string   `json:"sync_push_url,omitempty"`
}

type patchRulesetRequest struct {
	Version        *int     `json:"version"`
	ProfileName    *string  `json:"profile_name,omitempty"`
	Platform       *string  `json:"platform,omitempty"`
	Mode           *string  `json:"mode,omitempty"`
	AppIdentifiers []string `json:"app_identifiers,omitempty"`
	BypassCIDRs    []string `json:"bypass_cidrs,omitempty"`
	SyncPushURL    *string  `json:"sync_push_url,omitempty"`
}

type syncResponse struct {
	RulesetID            string             `json:"ruleset_id"`
	TenantID             string             `json:"tenant_id"`
	DegradedFallbackUsed bool               `json:"degraded_fallback_used"`
	FallbackCode         string             `json:"fallback_code,omitempty"`
	ProbeStatus          int                `json:"probe_status,omitempty"`
	Ruleset              SplitTunnelRuleset `json:"ruleset"`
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
		_, err := tx.CreateBucketIfNotExists(rulesetsBucket)
		return err
	}); err != nil {
		return nil, fmt.Errorf("f55: init bucket: %w", err)
	}
	idem := cfg.Idempotency
	if idem == nil {
		var err error
		idem, err = idempotency.NewStore(cfg.DB)
		if err != nil {
			return nil, fmt.Errorf("f55: init idempotency: %w", err)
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

func (s *Service) VerifyRulesetSignature(rs SplitTunnelRuleset) bool {
	digest := computeRulesetDigest(rs)
	if subtle.ConstantTimeCompare([]byte(digest), []byte(rs.RulesetDigest)) != 1 {
		return false
	}
	mac := hmac.New(sha256.New, s.hmacKey)
	_, _ = mac.Write([]byte(digest))
	expected := hex.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(expected), []byte(rs.RulesetSignature)) == 1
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
	case len(parts) == 2 && parts[1] == "sync" && r.Method == http.MethodPost:
		s.handleSync(w, r, p, parts[0])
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
		rec, found, err := s.idem.Lookup(p.TenantID, "f55:create", idemKey, rawBody)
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

	var req createRulesetRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	req.ProfileName = strings.TrimSpace(req.ProfileName)
	req.Platform = strings.ToLower(strings.TrimSpace(req.Platform))
	req.Mode = strings.ToLower(strings.TrimSpace(req.Mode))
	if req.ProfileName == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "profile_name is required")
		return
	}
	if !isValidPlatform(req.Platform) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PLATFORM", "platform must be one of macos, windows, linux, ios, android")
		return
	}
	if !isValidMode(req.Mode) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_MODE", "mode must be include or exclude")
		return
	}
	apps := normalizeList(req.AppIdentifiers)
	if len(apps) == 0 {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_APP_IDENTIFIERS", "app_identifiers must be non-empty")
		return
	}
	cidrs, err := normalizeCIDRs(req.BypassCIDRs)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_CIDR", err.Error())
		return
	}
	syncURL := strings.TrimSpace(req.SyncPushURL)
	if syncURL != "" {
		if err := validateProbeURL(syncURL, s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	now := s.now()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("st-%d-%d", now.Unix(), s.seq.Add(1))
	}
	rs := SplitTunnelRuleset{
		ID:             id,
		TenantID:       p.TenantID,
		ProfileName:    req.ProfileName,
		Platform:       req.Platform,
		Mode:           req.Mode,
		AppIdentifiers: apps,
		BypassCIDRs:    cidrs,
		SyncPushURL:    syncURL,
		Version:        1,
		CreatedBy:      p.ActorID,
		UpdatedBy:      p.ActorID,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	s.signRuleset(&rs)

	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(rulesetsBucket)
		if raw := b.Get(key); raw != nil {
			var existing SplitTunnelRuleset
			if json.Unmarshal(raw, &existing) == nil && existing.DeletedAt != nil {
				return errTombstoned
			}
			return errors.New("split tunnel ruleset already exists")
		}
		buf, err := json.Marshal(rs)
		if err != nil {
			return err
		}
		return b.Put(key, buf)
	})
	if err != nil {
		if errors.Is(err, errTombstoned) {
			auth.WriteJSONError(w, http.StatusConflict, "RULESET_TOMBSTONED", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusConflict, "RULESET_EXISTS", err.Error())
		return
	}

	respBytes, _ := json.Marshal(rs)
	if idemKey != "" {
		_ = s.idem.Save(p.TenantID, "f55:create", idemKey, rawBody, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) handleList(w http.ResponseWriter, _ *http.Request, p auth.Principal) {
	items := make([]SplitTunnelRuleset, 0)
	prefix := p.TenantID + ":"
	_ = s.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(rulesetsBucket).ForEach(func(k, v []byte) error {
			if !strings.HasPrefix(string(k), prefix) {
				return nil
			}
			var rs SplitTunnelRuleset
			if json.Unmarshal(v, &rs) == nil && rs.DeletedAt == nil {
				items = append(items, rs)
			}
			return nil
		})
	})
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	resp, _ := json.Marshal(map[string]any{"items": items, "count": len(items)})
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handleGet(w http.ResponseWriter, _ *http.Request, p auth.Principal, id string) {
	rs, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	resp, _ := json.Marshal(rs)
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handlePatch(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	rawBody, err := readBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	var req patchRulesetRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	if req.Version == nil || *req.Version < 1 {
		auth.WriteJSONError(w, http.StatusBadRequest, "VERSION_REQUIRED", "positive version is required")
		return
	}
	if req.Platform != nil {
		plat := strings.ToLower(strings.TrimSpace(*req.Platform))
		if !isValidPlatform(plat) {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PLATFORM", "platform must be one of macos, windows, linux, ios, android")
			return
		}
		req.Platform = &plat
	}
	if req.Mode != nil {
		mode := strings.ToLower(strings.TrimSpace(*req.Mode))
		if !isValidMode(mode) {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_MODE", "mode must be include or exclude")
			return
		}
		req.Mode = &mode
	}
	var normalizedCIDRs []string
	if req.BypassCIDRs != nil {
		normalizedCIDRs, err = normalizeCIDRs(req.BypassCIDRs)
		if err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_CIDR", err.Error())
			return
		}
	}
	var normalizedApps []string
	if req.AppIdentifiers != nil {
		normalizedApps = normalizeList(req.AppIdentifiers)
		if len(normalizedApps) == 0 {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_APP_IDENTIFIERS", "app_identifiers must be non-empty")
			return
		}
	}
	if req.SyncPushURL != nil && strings.TrimSpace(*req.SyncPushURL) != "" {
		if err := validateProbeURL(strings.TrimSpace(*req.SyncPushURL), s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	var updated SplitTunnelRuleset
	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(rulesetsBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur SplitTunnelRuleset
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		if cur.Version != *req.Version {
			return errVersionConflict
		}
		if req.ProfileName != nil {
			name := strings.TrimSpace(*req.ProfileName)
			if name == "" {
				return errors.New("profile_name cannot be empty")
			}
			cur.ProfileName = name
		}
		if req.Platform != nil {
			cur.Platform = *req.Platform
		}
		if req.Mode != nil {
			cur.Mode = *req.Mode
		}
		if req.AppIdentifiers != nil {
			cur.AppIdentifiers = normalizedApps
		}
		if req.BypassCIDRs != nil {
			cur.BypassCIDRs = normalizedCIDRs
		}
		if req.SyncPushURL != nil {
			cur.SyncPushURL = strings.TrimSpace(*req.SyncPushURL)
		}
		cur.Version++
		cur.UpdatedBy = p.ActorID
		cur.UpdatedAt = s.now()
		s.signRuleset(&cur)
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
		b := tx.Bucket(rulesetsBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur SplitTunnelRuleset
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

func (s *Service) handleSync(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	rs, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	degraded := false
	fallbackCode := ""
	probeStatus := 0

	if rs.SyncPushURL == "" {
		degraded = true
		fallbackCode = ErrCodeProviderUnavailable
	} else {
		req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, rs.SyncPushURL, nil)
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
		b := tx.Bucket(rulesetsBucket)
		raw := b.Get(key)
		if raw == nil {
			return nil
		}
		var cur SplitTunnelRuleset
		if json.Unmarshal(raw, &cur) != nil || cur.DeletedAt != nil {
			return nil
		}
		cur.DegradedFallbackUsed = degraded
		cur.LastSyncCode = fallbackCode
		cur.LastSyncAt = &now
		cur.Version++
		cur.UpdatedAt = now
		cur.UpdatedBy = p.ActorID
		s.signRuleset(&cur)
		if buf, mErr := json.Marshal(cur); mErr == nil {
			_ = b.Put(key, buf)
			rs = cur
		}
		return nil
	})

	out, _ := json.Marshal(syncResponse{
		RulesetID:            rs.ID,
		TenantID:             p.TenantID,
		DegradedFallbackUsed: degraded,
		FallbackCode:         fallbackCode,
		ProbeStatus:          probeStatus,
		Ruleset:              rs,
	})
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Service) loadActive(tenantID, id string) (SplitTunnelRuleset, error) {
	var rs SplitTunnelRuleset
	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(rulesetsBucket).Get(compositeKey(tenantID, id))
		if raw == nil {
			return errNotFound
		}
		if err := json.Unmarshal(raw, &rs); err != nil {
			return err
		}
		if rs.DeletedAt != nil {
			return errNotFound
		}
		return nil
	})
	return rs, err
}

func (s *Service) signRuleset(rs *SplitTunnelRuleset) {
	digest := computeRulesetDigest(*rs)
	rs.RulesetDigest = digest
	mac := hmac.New(sha256.New, s.hmacKey)
	_, _ = mac.Write([]byte(digest))
	rs.RulesetSignature = hex.EncodeToString(mac.Sum(nil))
}

func computeRulesetDigest(rs SplitTunnelRuleset) string {
	canonical := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s|%d",
		rs.TenantID, rs.ID, rs.ProfileName, rs.Platform, rs.Mode,
		strings.Join(rs.AppIdentifiers, ","), strings.Join(rs.BypassCIDRs, ","),
		rs.Version)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

func isValidPlatform(platform string) bool {
	switch platform {
	case PlatformMacOS, PlatformWindows, PlatformLinux, PlatformIOS, PlatformAndroid:
		return true
	default:
		return false
	}
}

func isValidMode(mode string) bool {
	return mode == ModeInclude || mode == ModeExclude
}

func normalizeList(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func normalizeCIDRs(in []string) ([]string, error) {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		_, ipNet, err := net.ParseCIDR(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", trimmed, err)
		}
		canon := ipNet.String()
		if _, ok := seen[canon]; !ok {
			seen[canon] = struct{}{}
			out = append(out, canon)
		}
	}
	sort.Strings(out)
	return out, nil
}

func compositeKey(tenantID, id string) []byte {
	return []byte(tenantID + ":" + id)
}

func validateProbeURL(raw string, allowLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("sync_push_url must be a valid http or https URL")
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
