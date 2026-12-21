package f42_sovereign_ha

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
	FeatureCode                = "R28-F42"
	CloudEventType             = "com.aether.r28.sovereign_ha_control_plane_headscale.v1"
	CanonicalRoute             = "/api/v2/vipro_vpn/sovereign-ha-control-plane-headscale"
	AliasRoute                 = "/api/v2/controlplane/ha-raft"
	ProviderCode               = "CORE42"
	ErrCodeProviderUnavailable = "CORE42_PROVIDER_UNAVAILABLE"

	QuorumHealthy          = "quorum_healthy"
	QuorumLeaderElection   = "leader_election"
	QuorumDegradedReadOnly = "degraded_readonly"

	maxRequestBodyBytes = 1 << 20
)

var (
	clustersBucket = []byte("f42_sovereign_ha_clusters")
	readRoles      = []string{"admin", "operator", "viewer", "reader"}
	writeRoles     = []string{"admin", "operator"}
)

var (
	errNotFound        = errors.New("ha cluster not found")
	errVersionConflict = errors.New("optimistic locking version conflict")
	errTombstoned      = errors.New("ha cluster is soft-deleted and cannot be resurrected")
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

type HACluster struct {
	ID                   string     `json:"id"`
	TenantID             string     `json:"tenant_id"`
	ClusterName          string     `json:"cluster_name"`
	RaftTerm             int64      `json:"raft_term"`
	LeaderNodeID         string     `json:"leader_node_id"`
	PeerNodes            []string   `json:"peer_nodes"`
	QuorumState          string     `json:"quorum_state"`
	PeerProbeURL         string     `json:"peer_probe_url,omitempty"`
	SnapshotDigest       string     `json:"snapshot_digest"`
	SnapshotSignature    string     `json:"snapshot_signature"`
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

type createClusterRequest struct {
	ID           string   `json:"id,omitempty"`
	ClusterName  string   `json:"cluster_name"`
	LeaderNodeID string   `json:"leader_node_id"`
	PeerNodes    []string `json:"peer_nodes"`
	PeerProbeURL string   `json:"peer_probe_url,omitempty"`
}

type patchClusterRequest struct {
	Version      *int     `json:"version"`
	RaftTerm     *int64   `json:"raft_term,omitempty"`
	LeaderNodeID *string  `json:"leader_node_id,omitempty"`
	QuorumState  *string  `json:"quorum_state,omitempty"`
	PeerNodes    []string `json:"peer_nodes,omitempty"`
	PeerProbeURL *string  `json:"peer_probe_url,omitempty"`
}

type quorumProbeResponse struct {
	ClusterID            string    `json:"cluster_id"`
	TenantID             string    `json:"tenant_id"`
	QuorumState          string    `json:"quorum_state"`
	RaftTerm             int64     `json:"raft_term"`
	DegradedFallbackUsed bool      `json:"degraded_fallback_used"`
	FallbackCode         string    `json:"fallback_code,omitempty"`
	ProbeStatus          int       `json:"probe_status,omitempty"`
	Cluster              HACluster `json:"cluster"`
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
			return nil, fmt.Errorf("f42: generate ed25519 key: %w", err)
		}
	} else {
		if len(priv) != ed25519.PrivateKeySize {
			return nil, errors.New("signing private key must be 64-byte Ed25519 key")
		}
		pub = priv.Public().(ed25519.PublicKey)
	}

	if err := cfg.DB.Update(func(tx *bbolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(clustersBucket)
		return err
	}); err != nil {
		return nil, fmt.Errorf("f42: init bucket: %w", err)
	}

	idem := cfg.Idempotency
	if idem == nil {
		var err error
		idem, err = idempotency.NewStore(cfg.DB)
		if err != nil {
			return nil, fmt.Errorf("f42: init idempotency: %w", err)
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

func (s *Service) VerifySnapshotSignature(c HACluster) bool {
	digest := computeSnapshotDigest(c)
	if digest != c.SnapshotDigest {
		return false
	}
	return crypto.VerifyEd25519(s.pubKey, []byte(digest), c.SnapshotSignature)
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
		rec, found, err := s.idem.Lookup(p.TenantID, "f42:create", idemKey, rawBody)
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

	var req createClusterRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	req.ClusterName = strings.TrimSpace(req.ClusterName)
	req.LeaderNodeID = strings.TrimSpace(req.LeaderNodeID)
	nodes := normalizeNodes(req.PeerNodes)
	if req.ClusterName == "" || req.LeaderNodeID == "" || len(nodes) < 3 || len(nodes)%2 == 0 {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_QUORUM", "cluster_name, leader_node_id, and an odd number (>=3) of peer_nodes are required for Raft quorum")
		return
	}
	if strings.TrimSpace(req.PeerProbeURL) != "" {
		if err := validateProbeURL(strings.TrimSpace(req.PeerProbeURL), s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	now := s.now()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("ha-%d-%d", now.Unix(), s.seq.Add(1))
	}
	cluster := HACluster{
		ID:           id,
		TenantID:     p.TenantID,
		ClusterName:  req.ClusterName,
		RaftTerm:     1,
		LeaderNodeID: req.LeaderNodeID,
		PeerNodes:    nodes,
		QuorumState:  QuorumHealthy,
		PeerProbeURL: strings.TrimSpace(req.PeerProbeURL),
		Version:      1,
		CreatedBy:    p.ActorID,
		UpdatedBy:    p.ActorID,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	s.signCluster(&cluster)

	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(clustersBucket)
		if raw := b.Get(key); raw != nil {
			var existing HACluster
			if json.Unmarshal(raw, &existing) == nil && existing.DeletedAt != nil {
				return errTombstoned
			}
			return errors.New("ha cluster already exists")
		}
		buf, err := json.Marshal(cluster)
		if err != nil {
			return err
		}
		return b.Put(key, buf)
	})
	if err != nil {
		if errors.Is(err, errTombstoned) {
			auth.WriteJSONError(w, http.StatusConflict, "CLUSTER_TOMBSTONED", err.Error())
			return
		}
		auth.WriteJSONError(w, http.StatusConflict, "CLUSTER_EXISTS", err.Error())
		return
	}

	respBytes, _ := json.Marshal(cluster)
	if idemKey != "" {
		_ = s.idem.Save(p.TenantID, "f42:create", idemKey, rawBody, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) handleList(w http.ResponseWriter, _ *http.Request, p auth.Principal) {
	items := make([]HACluster, 0)
	prefix := p.TenantID + ":"
	_ = s.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(clustersBucket).ForEach(func(k, v []byte) error {
			if !strings.HasPrefix(string(k), prefix) {
				return nil
			}
			var c HACluster
			if json.Unmarshal(v, &c) == nil && c.DeletedAt == nil {
				items = append(items, c)
			}
			return nil
		})
	})
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	resp, _ := json.Marshal(map[string]any{"items": items, "count": len(items)})
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handleGet(w http.ResponseWriter, _ *http.Request, p auth.Principal, id string) {
	c, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	resp, _ := json.Marshal(c)
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handlePatch(w http.ResponseWriter, r *http.Request, p auth.Principal, id string) {
	rawBody, err := readBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	var req patchClusterRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON payload")
		return
	}
	if req.Version == nil || *req.Version < 1 {
		auth.WriteJSONError(w, http.StatusBadRequest, "VERSION_REQUIRED", "positive version is required")
		return
	}
	if req.QuorumState != nil {
		st := *req.QuorumState
		if st != QuorumHealthy && st != QuorumLeaderElection && st != QuorumDegradedReadOnly {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_STATE", "invalid quorum_state")
			return
		}
	}
	if req.PeerProbeURL != nil && strings.TrimSpace(*req.PeerProbeURL) != "" {
		if err := validateProbeURL(strings.TrimSpace(*req.PeerProbeURL), s.allowLoopbackForTest); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_PROBE_URL", err.Error())
			return
		}
	}

	var updated HACluster
	key := compositeKey(p.TenantID, id)
	err = s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(clustersBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur HACluster
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		if cur.DeletedAt != nil {
			return errNotFound
		}
		if cur.Version != *req.Version {
			return errVersionConflict
		}
		if req.RaftTerm != nil && *req.RaftTerm > cur.RaftTerm {
			cur.RaftTerm = *req.RaftTerm
		}
		if req.LeaderNodeID != nil && strings.TrimSpace(*req.LeaderNodeID) != "" {
			cur.LeaderNodeID = strings.TrimSpace(*req.LeaderNodeID)
		}
		if req.QuorumState != nil {
			cur.QuorumState = *req.QuorumState
		}
		if len(req.PeerNodes) > 0 {
			nodes := normalizeNodes(req.PeerNodes)
			if len(nodes) < 3 || len(nodes)%2 == 0 {
				return errors.New("peer_nodes must have an odd count >= 3")
			}
			cur.PeerNodes = nodes
		}
		if req.PeerProbeURL != nil {
			cur.PeerProbeURL = strings.TrimSpace(*req.PeerProbeURL)
		}
		cur.Version++
		cur.UpdatedBy = p.ActorID
		cur.UpdatedAt = s.now()
		s.signCluster(&cur)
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
		switch {
		case errors.Is(err, errNotFound):
			auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		case errors.Is(err, errVersionConflict):
			auth.WriteJSONError(w, http.StatusConflict, "VERSION_CONFLICT", err.Error())
		default:
			auth.WriteJSONError(w, http.StatusBadRequest, "INVALID_QUORUM", err.Error())
		}
		return
	}
	resp, _ := json.Marshal(updated)
	writeRawJSON(w, http.StatusOK, resp)
}

func (s *Service) handleDelete(w http.ResponseWriter, _ *http.Request, p auth.Principal, id string) {
	key := compositeKey(p.TenantID, id)
	var version int
	err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(clustersBucket)
		raw := b.Get(key)
		if raw == nil {
			return errNotFound
		}
		var cur HACluster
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
	c, err := s.loadActive(p.TenantID, id)
	if err != nil {
		auth.WriteJSONError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
		return
	}
	degraded := false
	fallbackCode := ""
	probeStatus := 0

	if c.PeerProbeURL == "" {
		degraded = true
		fallbackCode = ErrCodeProviderUnavailable
	} else {
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, c.PeerProbeURL, nil)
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
		b := tx.Bucket(clustersBucket)
		raw := b.Get(key)
		if raw == nil {
			return nil
		}
		var cur HACluster
		if json.Unmarshal(raw, &cur) != nil || cur.DeletedAt != nil {
			return nil
		}
		cur.DegradedFallbackUsed = degraded
		cur.LastProbeCode = fallbackCode
		cur.LastProbeAt = &now
		if degraded {
			cur.QuorumState = QuorumDegradedReadOnly
		} else {
			cur.QuorumState = QuorumHealthy
		}
		cur.Version++
		cur.UpdatedAt = now
		cur.UpdatedBy = p.ActorID
		s.signCluster(&cur)
		if buf, mErr := json.Marshal(cur); mErr == nil {
			_ = b.Put(key, buf)
			c = cur
		}
		return nil
	})

	out, _ := json.Marshal(quorumProbeResponse{
		ClusterID:            c.ID,
		TenantID:             p.TenantID,
		QuorumState:          c.QuorumState,
		RaftTerm:             c.RaftTerm,
		DegradedFallbackUsed: degraded,
		FallbackCode:         fallbackCode,
		ProbeStatus:          probeStatus,
		Cluster:              c,
	})
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Service) loadActive(tenantID, id string) (HACluster, error) {
	var c HACluster
	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(clustersBucket).Get(compositeKey(tenantID, id))
		if raw == nil {
			return errNotFound
		}
		if err := json.Unmarshal(raw, &c); err != nil {
			return err
		}
		if c.DeletedAt != nil {
			return errNotFound
		}
		return nil
	})
	return c, err
}

func (s *Service) signCluster(c *HACluster) {
	digest := computeSnapshotDigest(*c)
	c.SnapshotDigest = digest
	c.SnapshotSignature = crypto.SignEd25519(s.privKey, []byte(digest))
}

func computeSnapshotDigest(c HACluster) string {
	nodes := append([]string(nil), c.PeerNodes...)
	sort.Strings(nodes)
	canonical := fmt.Sprintf("%s|%s|%d|%s|%s|%s|%d",
		c.TenantID, c.ID, c.RaftTerm, c.LeaderNodeID, strings.Join(nodes, ","), c.QuorumState, c.Version)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

func normalizeNodes(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, n := range in {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		if _, ok := seen[n]; !ok {
			seen[n] = struct{}{}
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func compositeKey(tenantID, id string) []byte {
	return []byte(tenantID + ":" + id)
}

func validateProbeURL(raw string, allowLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("peer_probe_url must be a valid http or https URL")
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
