package f37_federation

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
	FeatureCode                = "R28-F37"
	CloudEventType             = "com.aether.r28.cross_org_federated_sharing_data_marketplace.v1"
	CanonicalRoute             = "/api/v2/vipro_vpn/cross-org-federated-sharing-data-marketplace"
	AliasRoute                 = "/api/v2/enterprise/federation"
	ProviderCode               = "CORE37"
	ErrCodeProviderUnavailable = "CORE37_PROVIDER_UNAVAILABLE"

	TrustPending  = "pending"
	TrustVerified = "verified"
	TrustDegraded = "degraded"
	TrustRevoked  = "revoked"

	maxRequestBodyBytes = 1 << 20
)

var (
	linksBucket    = []byte("f37_federation_links")
	listingsBucket = []byte("f37_federation_listings")
	readRoles      = []string{"admin", "operator", "viewer", "reader"}
	writeRoles     = []string{"admin", "operator"}
)

var (
	errNotFound        = errors.New("federation link not found")
	errVersionConflict = errors.New("optimistic locking version conflict")
	errTombstoned      = errors.New("federation link is soft-deleted and cannot be resurrected")
)

type Config struct {
	DB                   *bbolt.DB
	Guard                *auth.Guard
	SigningPrivateKey    ed25519.PrivateKey
	Idempotency          *idempotency.Store
	Limiter              *ratelimit.Limiter
	HTTPClient           *resilienthttp.Client
	AllowLoopbackForTest bool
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
	now                  func() time.Time
	seq                  atomic.Uint64
}

type FederationLink struct {
	ID                   string        `json:"id"`
	TenantID             string        `json:"tenant_id"`
	PeerOrgID            string        `json:"peer_org_id"`
	PeerEndpointURL      string        `json:"peer_endpoint_url"`
	CapabilityScopes     []string      `json:"capability_scopes"`
	TrustState           string        `json:"trust_state"`
	HandshakeDigest      string        `json:"handshake_digest"`
	HandshakeSignature   string        `json:"handshake_signature"`
	DegradedFallbackUsed bool          `json:"degraded_fallback_used"`
	LastProbeCode        string        `json:"last_probe_code,omitempty"`
	LastProbeAt          *time.Time    `json:"last_probe_at,omitempty"`
	Listings             []DataListing `json:"listings,omitempty"`
	Version              int           `json:"version"`
	CreatedBy            string        `json:"created_by"`
	UpdatedBy            string        `json:"updated_by"`
	CreatedAt            time.Time     `json:"created_at"`
	UpdatedAt            time.Time     `json:"updated_at"`
	DeletedAt            *time.Time    `json:"deleted_at,omitempty"`
	DeletedBy            string        `json:"deleted_by,omitempty"`
}

type DataListing struct {
	ID            string    `json:"id"`
	DatasetSlug   string    `json:"dataset_slug"`
	AccessTier    string    `json:"access_tier"`
	AuditChecksum string    `json:"audit_checksum"`
	CreatedAt     time.Time `json:"created_at"`
}

type createLinkRequest struct {
	ID               string   `json:"id,omitempty"`
	PeerOrgID        string   `json:"peer_org_id"`
	PeerEndpointURL  string   `json:"peer_endpoint_url"`
	CapabilityScopes []string `json:"capability_scopes"`
	DatasetSlug      string   `json:"dataset_slug,omitempty"`
	AccessTier       string   `json:"access_tier,omitempty"`
}

type patchLinkRequest struct {
	Version          *int     `json:"version"`
	CapabilityScopes []string `json:"capability_scopes,omitempty"`
	TrustState       *string  `json:"trust_state,omitempty"`
	PeerEndpointURL  *string  `json:"peer_endpoint_url,omitempty"`
}

type negotiateResponse struct {
	LinkID               string         `json:"link_id"`
	TenantID             string         `json:"tenant_id"`
	TrustState           string         `json:"trust_state"`
	DegradedFallbackUsed bool           `json:"degraded_fallback_used"`
	FallbackCode         string         `json:"fallback_code,omitempty"`
	ProbeStatus          int            `json:"probe_status,omitempty"`
	Link                 FederationLink `json:"link"`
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
			return nil, fmt.Errorf("f37: generate ed25519 key: %w", err)
		}
	} else {
		if len(priv) != ed25519.PrivateKeySize {
			return nil, errors.New("signing private key must be 64-byte Ed25519 key")
		}
		pub = priv.Public().(ed25519.PublicKey)
	}

	if err := cfg.DB.Update(func(tx *bbolt.Tx) error {
		if _, err := tx.CreateBucketIfNotExists(linksBucket); err != nil {
			return err
		}
		_, err := tx.CreateBucketIfNotExists(listingsBucket)
		return err
	}); err != nil {
		return nil, fmt.Errorf("f37: init buckets: %w", err)
	}

	idem := cfg.Idempotency
	if idem == nil {
		var err error
		idem, err = idempotency.NewStore(cfg.DB)
		if err != nil {
			return nil, fmt.Errorf("f37: init idempotency: %w", err)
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
		privKey:              priv,
		pubKey:               pub,
		idem:                 idem,
		limiter:              limiter,
		client:               client,
		allowLoopbackForTest: cfg.AllowLoopbackForTest,
		now:                  nowFn,
	}, nil
}

func (s *Service) PublicKey() ed25519.PublicKey {
	return s.pubKey
}

func (s *Service) VerifyHandshakeSignature(link FederationLink) bool {
	digest := computeHandshakeDigest(link)
	if digest != link.HandshakeDigest {
		return false
	}
	return crypto.VerifyEd25519(s.pubKey, []byte(digest), link.HandshakeSignature)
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
	case len(parts) == 2 && parts[1] == "negotiate" && r.Method == http.MethodPost:
		s.handleNegotiate(w, r, p, parts[0])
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
		rec, found, err := s.idem.Lookup(p.TenantID, "f37:create", idemKey, rawBody)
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

	var req createLinkRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	req.PeerOrgID = strings.TrimSpace(req.PeerOrgID)
	req.PeerEndpointURL = strings.TrimSpace(req.PeerEndpointURL)
	if req.PeerOrgID == "" || len(req.CapabilityScopes) == 0 {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "peer_org_id and capability_scopes are required")
		return
	}
	if err := validateEndpointURL(req.PeerEndpointURL, s.allowLoopbackForTest); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_ENDPOINT", err.Error())
		return
	}

	now := s.now()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("fed-%d-%d", now.Unix(), s.seq.Add(1))
	}
	scopes := normalizeScopes(req.CapabilityScopes)
	link := FederationLink{
		ID:               id,
		TenantID:         p.TenantID,
		PeerOrgID:        req.PeerOrgID,
		PeerEndpointURL:  req.PeerEndpointURL,
		CapabilityScopes: scopes,
		TrustState:       TrustPending,
		Version:          1,
		CreatedBy:        p.ActorID,
		UpdatedBy:        p.ActorID,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	if strings.TrimSpace(req.DatasetSlug) != "" {
		tier := strings.TrimSpace(req.AccessTier)
		if tier == "" {
			tier = "partner"
		}
		if tier != "public" && tier != "partner" && tier != "restricted" {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_TIER", "access_tier must be public, partner, or restricted")
			return
		}
		sum := sha256.Sum256([]byte(p.TenantID + "|" + id + "|" + req.DatasetSlug + "|" + tier))
		link.Listings = []DataListing{{
			ID:            fmt.Sprintf("lst-%d", s.seq.Add(1)),
			DatasetSlug:   strings.TrimSpace(req.DatasetSlug),
			AccessTier:    tier,
			AuditChecksum: hex.EncodeToString(sum[:]),
			CreatedAt:     now,
		}}
	}
	s.signLink(&link)

	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(linksBucket)
		if raw := b.Get(key); raw != nil {
			var existing FederationLink
			if json.Unmarshal(raw, &existing) == nil && existing.DeletedAt != nil {
				return errTombstoned
			}
			return errors.New("federation link already exists")
		}
		buf, err := json.Marshal(link)
		if err != nil {
			return err
		}
		return b.Put(key, buf)
	})
	if err != nil {
		if errors.Is(err, errTombstoned) {
			auth.WriteJSONError(w, http.StatusConflict, "LINK_TOMBSTONED", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusConflict, "LINK_EXISTS", err.Error())
		return
	}

	respBytes, _ := json.Marshal(link)
	if idemKey != "" {
		_ = s.idem.Save(p.TenantID, "f37:create", idemKey, rawBody, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) handleList(w http.ResponseWriter, _ *http.Request, p auth.Principal) {
	items := make([]FederationLink, 0)
	prefix := p.TenantID + ":"
	_ = s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(linksBucket)
		return b.ForEach(func(k, v []byte) error {
			if !strings.HasPrefix(string(k), prefix) {
				return nil
			}
			var link FederationLink
			if json.Unmarshal(v, &link) == nil && link.DeletedAt == nil {
				items = append(items, link)
			}
			return nil
		})
	})
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	resp, _ := json.Marshal(map[string]any{"items": items, "count": len(items)})
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handleGet(w http.ResponseWriter, _ *http.Request, p auth.Principal, id string) {
	link, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	resp, _ := json.Marshal(link)
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handlePatch(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	rawBody, err := readBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	var req patchLinkRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	if req.Version == nil || *req.Version < 1 {
		auth.WriteJSONError(w, http.StatusBadRequest, "VERSION_REQUIRED", "positive version is required for optimistic locking")
		return
	}
	if req.PeerEndpointURL != nil {
		if err := validateEndpointURL(strings.TrimSpace(*req.PeerEndpointURL), s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_ENDPOINT", err.Error())
			return
		}
	}
	if req.TrustState != nil {
		st := *req.TrustState
		if st != TrustPending && st != TrustVerified && st != TrustDegraded && st != TrustRevoked {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_STATE", "invalid trust_state")
			return
		}
	}

	var updated FederationLink
	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(linksBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur FederationLink
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		if cur.Version != *req.Version {
			return errVersionConflict
		}
		if len(req.CapabilityScopes) > 0 {
			cur.CapabilityScopes = normalizeScopes(req.CapabilityScopes)
		}
		if req.TrustState != nil {
			cur.TrustState = *req.TrustState
		}
		if req.PeerEndpointURL != nil {
			cur.PeerEndpointURL = strings.TrimSpace(*req.PeerEndpointURL)
		}
		cur.Version++
		cur.UpdatedBy = p.ActorID
		cur.UpdatedAt = s.now()
		s.signLink(&cur)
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
	var deleted FederationLink
	err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(linksBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur FederationLink
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		now := s.now()
		cur.TrustState = TrustRevoked
		cur.DeletedAt = &now
		cur.DeletedBy = p.ActorID
		cur.UpdatedAt = now
		cur.UpdatedBy = p.ActorID
		cur.Version++
		buf, err := json.Marshal(cur)
		if err != nil {
			return err
		}
		if err := b.Put(key, buf); err != nil {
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

func (s *Service) handleNegotiate(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	link, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}

	probeReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, link.PeerEndpointURL, nil)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_ENDPOINT", err.Error())
		return
	}
	probeReq.Header.Set("X-Federation-Digest", link.HandshakeDigest)
	probeReq.Header.Set("X-Federation-Signature", link.HandshakeSignature)

	degraded := false
	fallbackCode := ""
	probeStatus := 0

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

	now := s.now()
	key := compositeKey(p.TenantID, id)
	_ = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(linksBucket)
		raw := b.Get(key)
		if raw == nil {
			return nil
		}
		var cur FederationLink
		if json.Unmarshal(raw, &cur) != nil || cur.DeletedAt != nil {
			return nil
		}
		cur.DegradedFallbackUsed = degraded
		cur.LastProbeCode = fallbackCode
		cur.LastProbeAt = &now
		if degraded {
			cur.TrustState = TrustDegraded
		} else {
			cur.TrustState = TrustVerified
		}
		cur.Version++
		cur.UpdatedAt = now
		cur.UpdatedBy = p.ActorID
		s.signLink(&cur)
		if buf, mErr := json.Marshal(cur); mErr == nil {
			_ = b.Put(key, buf)
			link = cur
		}
		return nil
	})

	out, _ := json.Marshal(negotiateResponse{
		LinkID:               link.ID,
		TenantID:             p.TenantID,
		TrustState:           link.TrustState,
		DegradedFallbackUsed: degraded,
		FallbackCode:         fallbackCode,
		ProbeStatus:          probeStatus,
		Link:                 link,
	})
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Service) loadActive(tenantID, id string) (FederationLink, error) {
	var link FederationLink
	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(linksBucket).Get(compositeKey(tenantID, id))
		if raw == nil {
			return errNotFound
		}
		if err := json.Unmarshal(raw, &link); err != nil {
			return err
		}
		if link.DeletedAt != nil {
			return errNotFound
		}
		return nil
	})
	return link, err
}

func (s *Service) signLink(link *FederationLink) {
	digest := computeHandshakeDigest(*link)
	link.HandshakeDigest = digest
	link.HandshakeSignature = crypto.SignEd25519(s.privKey, []byte(digest))
}

func computeHandshakeDigest(link FederationLink) string {
	scopes := append([]string(nil), link.CapabilityScopes...)
	sort.Strings(scopes)
	canonical := fmt.Sprintf("%s|%s|%s|%s|%s|%d",
		link.TenantID, link.ID, link.PeerOrgID, link.PeerEndpointURL, strings.Join(scopes, ","), link.Version)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

func compositeKey(tenantID, id string) []byte {
	return []byte(tenantID + ":" + id)
}

func normalizeScopes(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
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

func validateEndpointURL(raw string, allowLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("peer_endpoint_url must be a valid http or https URL")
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
