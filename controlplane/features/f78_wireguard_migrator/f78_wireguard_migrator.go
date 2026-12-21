package f78_wireguard_migrator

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
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/resilienthttp"
)

const (
	FeatureCode                = "R28-F78"
	CloudEventType             = "com.aether.r28.one_click_tailscale_wireguard_migrator.v1"
	CanonicalRoute             = "/api/v2/vipro_vpn/one-click-tailscale-wireguard-migrator"
	AliasRoute                 = "/api/v2/migration/tailscale-wireguard"
	ProviderCode               = "CORE78"
	ErrCodeProviderUnavailable = "CORE78_PROVIDER_UNAVAILABLE"

	minPeerCount = 1
	maxPeerCount = 100000
	maxBodyBytes = 1 << 20
)

var (
	jobsBucket     = []byte("f78_migration_jobs")
	readRoles      = []string{"admin", "operator", "viewer", "reader"}
	writeRoles     = []string{"admin", "operator"}
	validPlatforms = map[string]bool{
		"tailscale":      true,
		"wireguard_conf": true,
		"headscale":      true,
		"zerotier":       true,
	}
)

var (
	errNotFound        = errors.New("migration job not found")
	errVersionConflict = errors.New("optimistic locking version conflict")
	errTombstoned      = errors.New("migration job is soft-deleted and cannot be resurrected")
)

type Config struct {
	DB                   *bbolt.DB
	Guard                *auth.Guard
	AESKey               []byte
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
	aesKey               []byte
	hmacKey              []byte
	idem                 *idempotency.Store
	limiter              *ratelimit.Limiter
	client               *resilienthttp.Client
	allowLoopbackForTest bool
	now                  func() time.Time
	seq                  atomic.Uint64
}

type MigrationJob struct {
	ID                    string     `json:"id"`
	TenantID              string     `json:"tenant_id"`
	JobName               string     `json:"job_name"`
	SourcePlatform        string     `json:"source_platform"`
	PeerCount             int        `json:"peer_count"`
	DryRun                bool       `json:"dry_run"`
	EncryptedImportBundle string     `json:"encrypted_import_bundle"`
	ImportSourceURL       string     `json:"import_source_url,omitempty"`
	MigrationDigest       string     `json:"migration_digest"`
	MigrationSignature    string     `json:"migration_signature"`
	DegradedFallbackUsed  bool       `json:"degraded_fallback_used"`
	LastProbeCode         string     `json:"last_probe_code,omitempty"`
	LastProbeAt           *time.Time `json:"last_probe_at,omitempty"`
	Version               int        `json:"version"`
	CreatedBy             string     `json:"created_by"`
	UpdatedBy             string     `json:"updated_by"`
	CreatedAt             time.Time  `json:"created_at"`
	UpdatedAt             time.Time  `json:"updated_at"`
	DeletedAt             *time.Time `json:"deleted_at,omitempty"`
	DeletedBy             string     `json:"deleted_by,omitempty"`
}

type createJobRequest struct {
	ID              string `json:"id,omitempty"`
	JobName         string `json:"job_name"`
	SourcePlatform  string `json:"source_platform"`
	PeerCount       int    `json:"peer_count"`
	DryRun          *bool  `json:"dry_run,omitempty"`
	ImportBundle    string `json:"import_bundle"`
	ImportSourceURL string `json:"import_source_url,omitempty"`
}

type patchJobRequest struct {
	Version         *int    `json:"version"`
	SourcePlatform  *string `json:"source_platform,omitempty"`
	PeerCount       *int    `json:"peer_count,omitempty"`
	DryRun          *bool   `json:"dry_run,omitempty"`
	ImportSourceURL *string `json:"import_source_url,omitempty"`
}

type probeResponse struct {
	JobID                string       `json:"job_id"`
	TenantID             string       `json:"tenant_id"`
	DegradedFallbackUsed bool         `json:"degraded_fallback_used"`
	FallbackCode         string       `json:"fallback_code,omitempty"`
	ProbeStatus          int          `json:"probe_status,omitempty"`
	Job                  MigrationJob `json:"job"`
}

func NewService(cfg Config) (*Service, error) {
	if cfg.DB == nil {
		return nil, errors.New("bbolt db is required")
	}
	if cfg.Guard == nil {
		return nil, errors.New("auth guard is required")
	}
	if len(cfg.AESKey) != 32 {
		return nil, errors.New("aes key must be 32 bytes")
	}
	if len(cfg.HMACKey) != 32 {
		return nil, errors.New("hmac key must be 32 bytes")
	}
	if err := cfg.DB.Update(func(tx *bbolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(jobsBucket)
		return err
	}); err != nil {
		return nil, fmt.Errorf("f78: init bucket: %w", err)
	}
	idem := cfg.Idempotency
	if idem == nil {
		var err error
		idem, err = idempotency.NewStore(cfg.DB)
		if err != nil {
			return nil, fmt.Errorf("f78: init idempotency: %w", err)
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
		aesKey:               append([]byte(nil), cfg.AESKey...),
		hmacKey:              append([]byte(nil), cfg.HMACKey...),
		idem:                 idem,
		limiter:              limiter,
		client:               client,
		allowLoopbackForTest: cfg.AllowLoopbackForTest,
		now:                  nowFn,
	}, nil
}

func (s *Service) DecryptImportBundle(job MigrationJob) (string, error) {
	pt, err := crypto.DecryptAESGCM(s.aesKey, job.EncryptedImportBundle, []byte(job.TenantID+":"+job.ID))
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

func (s *Service) VerifyMigrationSignature(job MigrationJob) bool {
	digest := computeMigrationDigest(job)
	if subtle.ConstantTimeCompare([]byte(digest), []byte(job.MigrationDigest)) != 1 {
		return false
	}
	mac := hmac.New(sha256.New, s.hmacKey)
	_, _ = mac.Write([]byte(digest))
	expected := hex.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(expected), []byte(job.MigrationSignature)) == 1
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
		rec, found, err := s.idem.Lookup(p.TenantID, "f78:create", idemKey, rawBody)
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

	var req createJobRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	req.JobName = strings.TrimSpace(req.JobName)
	req.SourcePlatform = strings.TrimSpace(req.SourcePlatform)
	req.ImportBundle = strings.TrimSpace(req.ImportBundle)
	req.ImportSourceURL = strings.TrimSpace(req.ImportSourceURL)
	if req.JobName == "" || req.ImportBundle == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "job_name and import_bundle are required")
		return
	}
	if !validPlatforms[req.SourcePlatform] {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PLATFORM", "source_platform must be tailscale, wireguard_conf, headscale, or zerotier")
		return
	}
	if req.PeerCount < minPeerCount || req.PeerCount > maxPeerCount {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PEER_COUNT", "peer_count must be between 1 and 100000")
		return
	}
	if req.ImportSourceURL != "" {
		if err := validateProbeURL(req.ImportSourceURL, s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	now := s.now()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("mig-%d-%d", now.Unix(), s.seq.Add(1))
	}
	encBundle, err := crypto.EncryptAESGCM(s.aesKey, []byte(req.ImportBundle), []byte(p.TenantID+":"+id))
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "CRYPTO_ERROR", "failed to encrypt import bundle")
		return
	}
	dryRun := true
	if req.DryRun != nil {
		dryRun = *req.DryRun
	}
	job := MigrationJob{
		ID:                    id,
		TenantID:              p.TenantID,
		JobName:               req.JobName,
		SourcePlatform:        req.SourcePlatform,
		PeerCount:             req.PeerCount,
		DryRun:                dryRun,
		EncryptedImportBundle: encBundle,
		ImportSourceURL:       req.ImportSourceURL,
		Version:               1,
		CreatedBy:             p.ActorID,
		UpdatedBy:             p.ActorID,
		CreatedAt:             now,
		UpdatedAt:             now,
	}
	s.signJob(&job)

	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(jobsBucket)
		if raw := b.Get(key); raw != nil {
			var existing MigrationJob
			if json.Unmarshal(raw, &existing) == nil && existing.DeletedAt != nil {
				return errTombstoned
			}
			return errors.New("migration job already exists")
		}
		buf, err := json.Marshal(job)
		if err != nil {
			return err
		}
		return b.Put(key, buf)
	})
	if err != nil {
		if errors.Is(err, errTombstoned) {
			auth.WriteJSONError(w, http.StatusConflict, "JOB_TOMBSTONED", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusConflict, "JOB_EXISTS", err.Error())
		return
	}

	respBytes, _ := json.Marshal(job)
	if idemKey != "" {
		_ = s.idem.Save(p.TenantID, "f78:create", idemKey, rawBody, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) handleList(w http.ResponseWriter, _ *http.Request, p auth.Principal) {
	items := make([]MigrationJob, 0)
	prefix := p.TenantID + ":"
	_ = s.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(jobsBucket).ForEach(func(k, v []byte) error {
			if !strings.HasPrefix(string(k), prefix) {
				return nil
			}
			var job MigrationJob
			if json.Unmarshal(v, &job) == nil && job.DeletedAt == nil {
				items = append(items, job)
			}
			return nil
		})
	})
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	resp, _ := json.Marshal(map[string]any{"items": items, "count": len(items)})
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handleGet(w http.ResponseWriter, _ *http.Request, p auth.Principal, id string) {
	job, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	resp, _ := json.Marshal(job)
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handlePatch(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	rawBody, err := readBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	var req patchJobRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	if req.Version == nil || *req.Version < 1 {
		auth.WriteJSONError(w, http.StatusBadRequest, "VERSION_REQUIRED", "positive version is required")
		return
	}
	if req.SourcePlatform != nil && !validPlatforms[strings.TrimSpace(*req.SourcePlatform)] {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PLATFORM", "invalid source_platform")
		return
	}
	if req.PeerCount != nil && (*req.PeerCount < minPeerCount || *req.PeerCount > maxPeerCount) {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PEER_COUNT", "peer_count must be between 1 and 100000")
		return
	}
	if req.ImportSourceURL != nil && strings.TrimSpace(*req.ImportSourceURL) != "" {
		if err := validateProbeURL(strings.TrimSpace(*req.ImportSourceURL), s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	var updated MigrationJob
	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(jobsBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur MigrationJob
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		if cur.Version != *req.Version {
			return errVersionConflict
		}
		if req.SourcePlatform != nil {
			cur.SourcePlatform = strings.TrimSpace(*req.SourcePlatform)
		}
		if req.PeerCount != nil {
			cur.PeerCount = *req.PeerCount
		}
		if req.DryRun != nil {
			cur.DryRun = *req.DryRun
		}
		if req.ImportSourceURL != nil {
			cur.ImportSourceURL = strings.TrimSpace(*req.ImportSourceURL)
		}
		cur.Version++
		cur.UpdatedBy = p.ActorID
		cur.UpdatedAt = s.now()
		s.signJob(&cur)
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
		b := tx.Bucket(jobsBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur MigrationJob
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
	job, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	degraded := false
	fallbackCode := ""
	probeStatus := 0

	if job.ImportSourceURL == "" {
		degraded = true
		fallbackCode = ErrCodeProviderUnavailable
	} else {
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, job.ImportSourceURL, nil)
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
		b := tx.Bucket(jobsBucket)
		raw := b.Get(key)
		if raw == nil {
			return nil
		}
		var cur MigrationJob
		if json.Unmarshal(raw, &cur) != nil || cur.DeletedAt != nil {
			return nil
		}
		cur.DegradedFallbackUsed = degraded
		cur.LastProbeCode = fallbackCode
		cur.LastProbeAt = &now
		cur.Version++
		cur.UpdatedAt = now
		cur.UpdatedBy = p.ActorID
		s.signJob(&cur)
		if buf, mErr := json.Marshal(cur); mErr == nil {
			_ = b.Put(key, buf)
			job = cur
		}
		return nil
	})

	out, _ := json.Marshal(probeResponse{
		JobID:                job.ID,
		TenantID:             p.TenantID,
		DegradedFallbackUsed: degraded,
		FallbackCode:         fallbackCode,
		ProbeStatus:          probeStatus,
		Job:                  job,
	})
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Service) loadActive(tenantID, id string) (MigrationJob, error) {
	var job MigrationJob
	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(jobsBucket).Get(compositeKey(tenantID, id))
		if raw == nil {
			return errNotFound
		}
		if err := json.Unmarshal(raw, &job); err != nil {
			return err
		}
		if job.DeletedAt != nil {
			return errNotFound
		}
		return nil
	})
	return job, err
}

func (s *Service) signJob(job *MigrationJob) {
	digest := computeMigrationDigest(*job)
	job.MigrationDigest = digest
	mac := hmac.New(sha256.New, s.hmacKey)
	_, _ = mac.Write([]byte(digest))
	job.MigrationSignature = hex.EncodeToString(mac.Sum(nil))
}

func computeMigrationDigest(job MigrationJob) string {
	canonical := fmt.Sprintf("%s|%s|%s|%s|%d|%t|%s|%d",
		job.TenantID, job.ID, job.JobName, job.SourcePlatform, job.PeerCount, job.DryRun, job.EncryptedImportBundle, job.Version)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

func compositeKey(tenantID, id string) []byte {
	return []byte(tenantID + ":" + id)
}

func validateProbeURL(raw string, allowLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("import_source_url must be a valid http or https URL")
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
