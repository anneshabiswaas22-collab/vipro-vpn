package f60_byo_cloud_relay

import (
	"crypto/ed25519"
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
	FeatureCode                = "R28-F60"
	CloudEventType             = "com.aether.r28.byo_cloud_relay_provisioner.v1"
	CanonicalRoute             = "/api/v2/vipro_vpn/1-click-byo-cloud-relay-provisioner"
	AliasRoute                 = "/api/v2/relays/byo-cloud"
	ProviderCode               = "CORE60"
	ErrCodeProviderUnavailable = "CORE60_PROVIDER_UNAVAILABLE"

	maxBodyBytes = 1 << 20
)

var (
	relaysBucket = []byte("f60_byo_cloud_relays")
	readRoles    = []string{"admin", "operator", "viewer", "reader"}
	writeRoles   = []string{"admin", "operator"}

	allowedCloudProviders = map[string]bool{
		"aws":          true,
		"gcp":          true,
		"azure":        true,
		"hetzner":      true,
		"digitalocean": true,
	}
)

var (
	errNotFound        = errors.New("byo cloud relay not found")
	errVersionConflict = errors.New("optimistic locking version conflict")
	errTombstoned      = errors.New("byo cloud relay is soft-deleted and cannot be resurrected")
)

type Config struct {
	DB                   *bbolt.DB
	Guard                *auth.Guard
	EncryptionKey        []byte
	SigningPrivateKey    ed25519.PrivateKey
	SigningPublicKey     ed25519.PublicKey
	Idempotency          *idempotency.Store
	Limiter              *ratelimit.Limiter
	HTTPClient           *resilienthttp.Client
	AllowLoopbackForTest bool
	Now                  func() time.Time
}

type Service struct {
	db                   *bbolt.DB
	guard                *auth.Guard
	encKey               []byte
	signPriv             ed25519.PrivateKey
	signPub              ed25519.PublicKey
	idem                 *idempotency.Store
	limiter              *ratelimit.Limiter
	client               *resilienthttp.Client
	allowLoopbackForTest bool
	now                  func() time.Time
	seq                  atomic.Uint64
}

type BYOCloudRelay struct {
	ID                      string     `json:"id"`
	TenantID                string     `json:"tenant_id"`
	RelayName               string     `json:"relay_name"`
	CloudProvider           string     `json:"cloud_provider"`
	Region                  string     `json:"region"`
	InstanceType            string     `json:"instance_type"`
	EncryptedBootstrapToken string     `json:"encrypted_bootstrap_token"`
	CloudAPIURL             string     `json:"cloud_api_url,omitempty"`
	ManifestDigest          string     `json:"manifest_digest"`
	ManifestSignature       string     `json:"manifest_signature"`
	ProvisionStatus         string     `json:"provision_status"`
	DegradedFallbackUsed    bool       `json:"degraded_fallback_used"`
	LastProvisionCode       string     `json:"last_provision_code,omitempty"`
	LastProvisionAt         *time.Time `json:"last_provision_at,omitempty"`
	Version                 int        `json:"version"`
	CreatedBy               string     `json:"created_by"`
	UpdatedBy               string     `json:"updated_by"`
	CreatedAt               time.Time  `json:"created_at"`
	UpdatedAt               time.Time  `json:"updated_at"`
	DeletedAt               *time.Time `json:"deleted_at,omitempty"`
	DeletedBy               string     `json:"deleted_by,omitempty"`
}

type createRelayRequest struct {
	ID             string `json:"id,omitempty"`
	RelayName      string `json:"relay_name"`
	CloudProvider  string `json:"cloud_provider"`
	Region         string `json:"region"`
	InstanceType   string `json:"instance_type"`
	BootstrapToken string `json:"bootstrap_token"`
	CloudAPIURL    string `json:"cloud_api_url,omitempty"`
}

type patchRelayRequest struct {
	Version        *int    `json:"version"`
	RelayName      *string `json:"relay_name,omitempty"`
	Region         *string `json:"region,omitempty"`
	InstanceType   *string `json:"instance_type,omitempty"`
	BootstrapToken *string `json:"bootstrap_token,omitempty"`
	CloudAPIURL    *string `json:"cloud_api_url,omitempty"`
}

type provisionResponse struct {
	RelayID              string        `json:"relay_id"`
	TenantID             string        `json:"tenant_id"`
	DegradedFallbackUsed bool          `json:"degraded_fallback_used"`
	FallbackCode         string        `json:"fallback_code,omitempty"`
	ProvisionHTTPStatus  int           `json:"provision_http_status,omitempty"`
	Relay                BYOCloudRelay `json:"relay"`
}

func NewService(cfg Config) (*Service, error) {
	if cfg.DB == nil {
		return nil, errors.New("bbolt db is required")
	}
	if cfg.Guard == nil {
		return nil, errors.New("auth guard is required")
	}
	if len(cfg.EncryptionKey) != 32 {
		return nil, errors.New("encryption key must be 32 bytes")
	}
	if len(cfg.SigningPrivateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("ed25519 signing private key is required")
	}
	signPub := cfg.SigningPublicKey
	if len(signPub) == 0 {
		derived, ok := cfg.SigningPrivateKey.Public().(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("failed to derive ed25519 public key")
		}
		signPub = derived
	} else if len(signPub) != ed25519.PublicKeySize {
		return nil, errors.New("ed25519 signing public key must be 32 bytes")
	}

	if err := cfg.DB.Update(func(tx *bbolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(relaysBucket)
		return err
	}); err != nil {
		return nil, fmt.Errorf("f60: init bucket: %w", err)
	}
	idem := cfg.Idempotency
	if idem == nil {
		var err error
		idem, err = idempotency.NewStore(cfg.DB)
		if err != nil {
			return nil, fmt.Errorf("f60: init idempotency: %w", err)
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
		encKey:               append([]byte(nil), cfg.EncryptionKey...),
		signPriv:             append(ed25519.PrivateKey(nil), cfg.SigningPrivateKey...),
		signPub:              append(ed25519.PublicKey(nil), signPub...),
		idem:                 idem,
		limiter:              limiter,
		client:               client,
		allowLoopbackForTest: cfg.AllowLoopbackForTest,
		now:                  nowFn,
	}, nil
}

func (s *Service) PublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), s.signPub...)
}

func (s *Service) VerifyRelayManifest(relay BYOCloudRelay) bool {
	digest := computeManifestDigest(relay)
	if subtle.ConstantTimeCompare([]byte(digest), []byte(relay.ManifestDigest)) != 1 {
		return false
	}
	return crypto.VerifyEd25519(s.signPub, []byte(digest), relay.ManifestSignature)
}

func (s *Service) DecryptBootstrapToken(relay BYOCloudRelay) (string, error) {
	plain, err := crypto.DecryptAESGCM(s.encKey, relay.EncryptedBootstrapToken, []byte(relay.TenantID+":"+relay.ID))
	if err != nil {
		return "", err
	}
	return string(plain), nil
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
	case len(parts) == 2 && parts[1] == "provision" && r.Method == http.MethodPost:
		s.handleProvision(w, r, p, parts[0])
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
		rec, found, err := s.idem.Lookup(p.TenantID, "f60:create", idemKey, rawBody)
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

	var req createRelayRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	req.RelayName = strings.TrimSpace(req.RelayName)
	req.CloudProvider = strings.ToLower(strings.TrimSpace(req.CloudProvider))
	req.Region = strings.TrimSpace(req.Region)
	req.InstanceType = strings.TrimSpace(req.InstanceType)
	req.CloudAPIURL = strings.TrimSpace(req.CloudAPIURL)

	if req.RelayName == "" || req.Region == "" || req.InstanceType == "" || strings.TrimSpace(req.BootstrapToken) == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "relay_name, region, instance_type, and bootstrap_token are required")
		return
	}
	if !allowedCloudProviders[req.CloudProvider] {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_CLOUD_PROVIDER", "cloud_provider must be one of aws, gcp, azure, hetzner, digitalocean")
		return
	}
	if req.CloudAPIURL != "" {
		if err := validateCloudAPIURL(req.CloudAPIURL, s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_CLOUD_API_URL", err.Error())
			return
		}
	}

	now := s.now()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("byo-%d-%d", now.Unix(), s.seq.Add(1))
	}
	encToken, err := crypto.EncryptAESGCM(s.encKey, []byte(req.BootstrapToken), []byte(p.TenantID+":"+id))
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "CRYPTO_ERROR", "failed to encrypt bootstrap token")
		return
	}

	relay := BYOCloudRelay{
		ID:                      id,
		TenantID:                p.TenantID,
		RelayName:               req.RelayName,
		CloudProvider:           req.CloudProvider,
		Region:                  req.Region,
		InstanceType:            req.InstanceType,
		EncryptedBootstrapToken: encToken,
		CloudAPIURL:             req.CloudAPIURL,
		ProvisionStatus:         "pending",
		Version:                 1,
		CreatedBy:               p.ActorID,
		UpdatedBy:               p.ActorID,
		CreatedAt:               now,
		UpdatedAt:               now,
	}
	s.signManifest(&relay)

	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(relaysBucket)
		if raw := b.Get(key); raw != nil {
			var existing BYOCloudRelay
			if json.Unmarshal(raw, &existing) == nil && existing.DeletedAt != nil {
				return errTombstoned
			}
			return errors.New("byo cloud relay already exists")
		}
		buf, err := json.Marshal(relay)
		if err != nil {
			return err
		}
		return b.Put(key, buf)
	})
	if err != nil {
		if errors.Is(err, errTombstoned) {
			auth.WriteJSONError(w, http.StatusConflict, "RELAY_TOMBSTONED", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusConflict, "RELAY_EXISTS", err.Error())
		return
	}

	respBytes, _ := json.Marshal(relay)
	if idemKey != "" {
		_ = s.idem.Save(p.TenantID, "f60:create", idemKey, rawBody, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) handleList(w http.ResponseWriter, _ *http.Request, p auth.Principal) {
	items := make([]BYOCloudRelay, 0)
	prefix := p.TenantID + ":"
	_ = s.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(relaysBucket).ForEach(func(k, v []byte) error {
			if !strings.HasPrefix(string(k), prefix) {
				return nil
			}
			var relay BYOCloudRelay
			if json.Unmarshal(v, &relay) == nil && relay.DeletedAt == nil {
				items = append(items, relay)
			}
			return nil
		})
	})
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	resp, _ := json.Marshal(map[string]any{"items": items, "count": len(items)})
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handleGet(w http.ResponseWriter, _ *http.Request, p auth.Principal, id string) {
	relay, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	resp, _ := json.Marshal(relay)
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handlePatch(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	rawBody, err := readBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	var req patchRelayRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	if req.Version == nil || *req.Version < 1 {
		auth.WriteJSONError(w, http.StatusBadRequest, "VERSION_REQUIRED", "positive version is required")
		return
	}
	if req.CloudAPIURL != nil && strings.TrimSpace(*req.CloudAPIURL) != "" {
		if err := validateCloudAPIURL(strings.TrimSpace(*req.CloudAPIURL), s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_CLOUD_API_URL", err.Error())
			return
		}
	}

	var updated BYOCloudRelay
	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(relaysBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur BYOCloudRelay
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		if cur.Version != *req.Version {
			return errVersionConflict
		}
		if req.RelayName != nil && strings.TrimSpace(*req.RelayName) != "" {
			cur.RelayName = strings.TrimSpace(*req.RelayName)
		}
		if req.Region != nil && strings.TrimSpace(*req.Region) != "" {
			cur.Region = strings.TrimSpace(*req.Region)
		}
		if req.InstanceType != nil && strings.TrimSpace(*req.InstanceType) != "" {
			cur.InstanceType = strings.TrimSpace(*req.InstanceType)
		}
		if req.CloudAPIURL != nil {
			cur.CloudAPIURL = strings.TrimSpace(*req.CloudAPIURL)
		}
		if req.BootstrapToken != nil && strings.TrimSpace(*req.BootstrapToken) != "" {
			encToken, err := crypto.EncryptAESGCM(s.encKey, []byte(*req.BootstrapToken), []byte(p.TenantID+":"+id))
			if err != nil {
				return err
			}
			cur.EncryptedBootstrapToken = encToken
		}
		cur.Version++
		cur.UpdatedBy = p.ActorID
		cur.UpdatedAt = s.now()
		s.signManifest(&cur)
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
		b := tx.Bucket(relaysBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur BYOCloudRelay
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
		cur.ProvisionStatus = "deleted"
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

func (s *Service) handleProvision(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	relay, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	degraded := false
	fallbackCode := ""
	provisionHTTPStatus := 0

	if relay.CloudAPIURL == "" {
		degraded = true
		fallbackCode = ErrCodeProviderUnavailable
	} else {
		req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, relay.CloudAPIURL, nil)
		if err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_CLOUD_API_URL", err.Error())
			return
		}
		resp, doErr := s.client.Do(r.Context(), p.TenantID, req)
		if doErr != nil {
			degraded = true
			fallbackCode = ErrCodeProviderUnavailable
		} else {
			provisionHTTPStatus = resp.StatusCode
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
		b := tx.Bucket(relaysBucket)
		raw := b.Get(key)
		if raw == nil {
			return nil
		}
		var cur BYOCloudRelay
		if json.Unmarshal(raw, &cur) != nil || cur.DeletedAt != nil {
			return nil
		}
		cur.DegradedFallbackUsed = degraded
		cur.LastProvisionCode = fallbackCode
		cur.LastProvisionAt = &now
		if degraded {
			cur.ProvisionStatus = "degraded"
		} else {
			cur.ProvisionStatus = "provisioned"
		}
		cur.Version++
		cur.UpdatedAt = now
		cur.UpdatedBy = p.ActorID
		s.signManifest(&cur)
		if buf, mErr := json.Marshal(cur); mErr == nil {
			_ = b.Put(key, buf)
			relay = cur
		}
		return nil
	})

	out, _ := json.Marshal(provisionResponse{
		RelayID:              relay.ID,
		TenantID:             p.TenantID,
		DegradedFallbackUsed: degraded,
		FallbackCode:         fallbackCode,
		ProvisionHTTPStatus:  provisionHTTPStatus,
		Relay:                relay,
	})
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Service) loadActive(tenantID, id string) (BYOCloudRelay, error) {
	var relay BYOCloudRelay
	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(relaysBucket).Get(compositeKey(tenantID, id))
		if raw == nil {
			return errNotFound
		}
		if err := json.Unmarshal(raw, &relay); err != nil {
			return err
		}
		if relay.DeletedAt != nil {
			return errNotFound
		}
		return nil
	})
	return relay, err
}

func (s *Service) signManifest(relay *BYOCloudRelay) {
	digest := computeManifestDigest(*relay)
	relay.ManifestDigest = digest
	relay.ManifestSignature = crypto.SignEd25519(s.signPriv, []byte(digest))
}

func computeManifestDigest(relay BYOCloudRelay) string {
	canonical := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s|%d",
		relay.TenantID, relay.ID, relay.RelayName, relay.CloudProvider, relay.Region, relay.InstanceType, relay.ProvisionStatus, relay.Version)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

func compositeKey(tenantID, id string) []byte {
	return []byte(tenantID + ":" + id)
}

func validateCloudAPIURL(raw string, allowLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("cloud_api_url must be a valid http or https URL")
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
