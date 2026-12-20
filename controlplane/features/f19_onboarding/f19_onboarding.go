// Package f19onboarding implements R28-F19 (Zero-Friction Importer & Interactive Templates).
// Part of #2 (R28-F19), Refs #18.
package f19onboarding

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	vcrypto "github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	"go.etcd.io/bbolt"
)

const (
	// CanonicalRoute is the primary v2 HTTP route prefix for R28-F19.
	CanonicalRoute = "/api/v2/vipro_vpn/zero-friction-importer-interactive-templates"
	// AliasRoute is the secondary shorthand route prefix for R28-F19.
	AliasRoute = "/api/v2/vipro_vpn/onboarding-importer"
	// CloudEventType is the canonical CloudEvent type emitted by R28-F19.
	CloudEventType = "com.aether.r28.zero_friction_importer_interactive_templates.v1"

	// Onboarding stages in strict forward progression order.
	StageDiscovered = "DISCOVERED"
	StageImported   = "IMPORTED"
	StageConfigured = "CONFIGURED"
	StageVerified   = "VERIFIED"
	StageCompleted  = "COMPLETED"

	// Supported VPN profile formats.
	FormatWireGuard = "wireguard"
	FormatSingBox   = "singbox"
	FormatOpenVPN   = "openvpn"

	maxRequestBodyBytes = 256 * 1024
	globalTemplateScope = "_catalog"
)

var (
	bucketSessions  = []byte("f19_onboarding_sessions")
	bucketTemplates = []byte("f19_onboarding_templates")
	bucketOutbox    = []byte("f19_cloudevents_outbox")

	// ErrNotFound indicates the requested record does not exist for the tenant.
	ErrNotFound = errors.New("onboarding session not found")
	// ErrVersionConflict indicates an optimistic locking mismatch.
	ErrVersionConflict = errors.New("version conflict")
	// ErrSoftDeleted indicates the record was soft-deleted and cannot be mutated or resurrected.
	ErrSoftDeleted = errors.New("onboarding session has been deleted")
	// ErrInvalidTransition indicates an invalid stage transition.
	ErrInvalidTransition = errors.New("invalid onboarding stage transition")
	// ErrInvalidProfile indicates an unsupported or malformed VPN profile.
	ErrInvalidProfile = errors.New("invalid VPN profile")

	stageOrder = map[string]int{
		StageDiscovered: 1,
		StageImported:   2,
		StageConfigured: 3,
		StageVerified:   4,
		StageCompleted:  5,
	}
)

// TemplateField describes an interactive prompt field for a template.
type TemplateField struct {
	Key          string `json:"key"`
	Label        string `json:"label"`
	Placeholder  string `json:"placeholder"`
	Required     bool   `json:"required"`
	Secret       bool   `json:"secret,omitempty"`
	DefaultValue string `json:"default_value,omitempty"`
}

// InteractiveTemplate represents a reusable onboarding configuration template.
type InteractiveTemplate struct {
	TemplateID    string          `json:"template_id"`
	Name          string          `json:"name"`
	Description   string          `json:"description"`
	Category      string          `json:"category"`
	ProfileFormat string          `json:"profile_format"`
	ConfigSnippet string          `json:"config_snippet"`
	ContentSHA256 string          `json:"content_sha256"`
	Fields        []TemplateField `json:"fields"`
	Recommended   bool            `json:"recommended"`
	Version       int64           `json:"version"`
	CreatedAt     time.Time       `json:"created_at"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

// OnboardingSession represents a tenant-scoped progressive disclosure session.
type OnboardingSession struct {
	TenantID        string     `json:"tenant_id"`
	SessionID       string     `json:"session_id"`
	Stage           string     `json:"stage"`
	TemplateID      string     `json:"template_id,omitempty"`
	ProfileFormat   string     `json:"profile_format,omitempty"`
	ProfileSHA256   string     `json:"profile_sha256,omitempty"`
	EndpointSummary string     `json:"endpoint_summary,omitempty"`
	ConfigNotes     string     `json:"config_notes,omitempty"`
	DisclosureStep  int        `json:"disclosure_step"`
	Version         int64      `json:"version"`
	DeletedAt       *time.Time `json:"deleted_at,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// ParsedProfile captures normalized metadata extracted from an imported VPN profile.
type ParsedProfile struct {
	Format          string `json:"format"`
	SHA256          string `json:"sha256"`
	EndpointSummary string `json:"endpoint_summary"`
	InterfaceCount  int    `json:"interface_count,omitempty"`
	PeerCount       int    `json:"peer_count,omitempty"`
	OutboundCount   int    `json:"outbound_count,omitempty"`
	RemoteCount     int    `json:"remote_count,omitempty"`
}

// CloudEventEnvelope wraps an HMAC-SHA256 signed CloudEvent stored in the outbox.
type CloudEventEnvelope struct {
	SpecVersion     string         `json:"specversion"`
	ID              string         `json:"id"`
	Type            string         `json:"type"`
	Source          string         `json:"source"`
	Subject         string         `json:"subject"`
	Time            time.Time      `json:"time"`
	DataContentType string         `json:"datacontenttype"`
	Data            map[string]any `json:"data"`
	Signature       string         `json:"signature"`
}

// Service implements the R28-F19 HTTP handlers backed by ACID bbolt storage.
type Service struct {
	db       *bbolt.DB
	guard    *auth.Guard
	idem     *idempotency.Store
	limiter  *ratelimit.Limiter
	eventKey []byte
	nowFn    func() time.Time
}

// NewService constructs a Service and ensures all required bbolt buckets and default templates exist.
func NewService(db *bbolt.DB, guard *auth.Guard, limiter *ratelimit.Limiter, masterKey []byte) (*Service, error) {
	if db == nil {
		return nil, errors.New("bbolt db is required")
	}
	if guard == nil {
		return nil, errors.New("auth guard is required")
	}
	if limiter == nil {
		limiter = ratelimit.NewLimiter(60, 20)
	}
	eventKey, err := vcrypto.DerivePurposeKey(masterKey, "f19-cloudevents-hmac-v1")
	if err != nil {
		return nil, err
	}
	idemStore, err := idempotency.NewStore(db)
	if err != nil {
		return nil, err
	}
	s := &Service{
		db:       db,
		guard:    guard,
		idem:     idemStore,
		limiter:  limiter,
		eventKey: eventKey,
		nowFn:    func() time.Time { return time.Now().UTC() },
	}
	if err := s.initBucketsAndSeed(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Service) initBucketsAndSeed() error {
	now := s.nowFn()
	return s.db.Update(func(tx *bbolt.Tx) error {
		if _, err := tx.CreateBucketIfNotExists(bucketSessions); err != nil {
			return err
		}
		tb, err := tx.CreateBucketIfNotExists(bucketTemplates)
		if err != nil {
			return err
		}
		if _, err := tx.CreateBucketIfNotExists(bucketOutbox); err != nil {
			return err
		}
		for _, tpl := range DefaultTemplates(now) {
			key := templateKey(globalTemplateScope, tpl.TemplateID)
			if tb.Get(key) != nil {
				continue
			}
			raw, err := json.Marshal(tpl)
			if err != nil {
				return err
			}
			if err := tb.Put(key, raw); err != nil {
				return err
			}
		}
		return nil
	})
}

// DefaultTemplates returns the built-in interactive onboarding template catalog.
func DefaultTemplates(now time.Time) []InteractiveTemplate {
	wgSnippet := "[Interface]\nPrivateKey = <PRIVATE_KEY>\nAddress = 10.77.0.2/32\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = <SERVER_PUBLIC_KEY>\nEndpoint = vpn.example.net:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n"
	sbSnippet := "{\n  \"outbounds\": [\n    {\n      \"type\": \"vless\",\n      \"tag\": \"primary-edge\",\n      \"server\": \"edge.example.net\",\n      \"server_port\": 443,\n      \"uuid\": \"<UUID>\"\n    }\n  ]\n}\n"
	ovSnippet := "client\ndev tun\nproto udp\nremote vpn.example.net 1194\nresolv-retry infinite\nnobind\npersist-key\npersist-tun\n"

	return []InteractiveTemplate{
		{
			TemplateID:    "tpl-wireguard-standard",
			Name:          "WireGuard Standard Tunnel",
			Description:   "Low-latency full-tunnel WireGuard configuration with split-DNS readiness.",
			Category:      "general",
			ProfileFormat: FormatWireGuard,
			ConfigSnippet: wgSnippet,
			ContentSHA256: vcrypto.SHA256Hex([]byte(wgSnippet)),
			Recommended:   true,
			Version:       1,
			CreatedAt:     now,
			UpdatedAt:     now,
			Fields: []TemplateField{
				{Key: "private_key", Label: "Client Private Key", Placeholder: "Base64 key", Required: true, Secret: true},
				{Key: "address", Label: "Tunnel IPv4 CIDR", Placeholder: "10.77.0.2/32", Required: true, DefaultValue: "10.77.0.2/32"},
				{Key: "endpoint", Label: "Peer Endpoint", Placeholder: "vpn.example.net:51820", Required: true},
			},
		},
		{
			TemplateID:    "tpl-singbox-edge",
			Name:          "Sing-Box Edge Outbound",
			Description:   "Structured Sing-Box JSON outbound template for multi-hop or TLS edge routing.",
			Category:      "stealth",
			ProfileFormat: FormatSingBox,
			ConfigSnippet: sbSnippet,
			ContentSHA256: vcrypto.SHA256Hex([]byte(sbSnippet)),
			Recommended:   true,
			Version:       1,
			CreatedAt:     now,
			UpdatedAt:     now,
			Fields: []TemplateField{
				{Key: "server", Label: "Edge Hostname", Placeholder: "edge.example.net", Required: true},
				{Key: "server_port", Label: "Edge Port", Placeholder: "443", Required: true, DefaultValue: "443"},
				{Key: "uuid", Label: "Client UUID", Placeholder: "00000000-0000-0000-0000-000000000000", Required: true, Secret: true},
			},
		},
		{
			TemplateID:    "tpl-openvpn-udp",
			Name:          "OpenVPN Legacy UDP",
			Description:   "Broad-compatibility UDP OpenVPN profile for restricted enterprise clients.",
			Category:      "compatibility",
			ProfileFormat: FormatOpenVPN,
			ConfigSnippet: ovSnippet,
			ContentSHA256: vcrypto.SHA256Hex([]byte(ovSnippet)),
			Recommended:   false,
			Version:       1,
			CreatedAt:     now,
			UpdatedAt:     now,
			Fields: []TemplateField{
				{Key: "remote_host", Label: "Remote Host", Placeholder: "vpn.example.net", Required: true},
				{Key: "remote_port", Label: "Remote Port", Placeholder: "1194", Required: true, DefaultValue: "1194"},
			},
		},
	}
}

// ValidateStageTransition enforces strict forward progressive disclosure transitions.
func ValidateStageTransition(from, to string) error {
	fromNorm := strings.ToUpper(strings.TrimSpace(from))
	toNorm := strings.ToUpper(strings.TrimSpace(to))
	fromRank, okFrom := stageOrder[fromNorm]
	toRank, okTo := stageOrder[toNorm]
	if !okFrom || !okTo {
		return fmt.Errorf("%w: unknown stage (%q -> %q)", ErrInvalidTransition, from, to)
	}
	if toRank != fromRank+1 {
		return fmt.Errorf("%w: cannot transition from %s to %s", ErrInvalidTransition, fromNorm, toNorm)
	}
	return nil
}

// ParseProfile detects or validates a WireGuard, Sing-Box JSON, or OpenVPN profile and returns its SHA-256 digest.
func ParseProfile(formatHint, raw string) (ParsedProfile, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ParsedProfile{}, fmt.Errorf("%w: empty profile content", ErrInvalidProfile)
	}
	format := strings.ToLower(strings.TrimSpace(formatHint))
	if format == "" {
		format = detectProfileFormat(trimmed)
	}
	sha := vcrypto.SHA256Hex([]byte(trimmed))

	switch format {
	case FormatWireGuard:
		return parseWireGuard(trimmed, sha)
	case FormatSingBox:
		return parseSingBox(trimmed, sha)
	case FormatOpenVPN:
		return parseOpenVPN(trimmed, sha)
	default:
		return ParsedProfile{}, fmt.Errorf("%w: unsupported format %q", ErrInvalidProfile, formatHint)
	}
}

func detectProfileFormat(content string) string {
	lower := strings.ToLower(content)
	if strings.HasPrefix(content, "{") && strings.Contains(lower, "\"outbounds\"") {
		return FormatSingBox
	}
	if strings.Contains(lower, "[interface]") && strings.Contains(lower, "[peer]") {
		return FormatWireGuard
	}
	for _, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "remote ") {
			return FormatOpenVPN
		}
	}
	return ""
}

func parseWireGuard(content, sha string) (ParsedProfile, error) {
	var ifaceCount, peerCount int
	var endpoint, address string
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		lower := strings.ToLower(line)
		switch lower {
		case "[interface]":
			ifaceCount++
			continue
		case "[peer]":
			peerCount++
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			key := strings.ToLower(strings.TrimSpace(k))
			val := strings.TrimSpace(v)
			if key == "endpoint" && endpoint == "" {
				endpoint = val
			} else if key == "address" && address == "" {
				address = val
			}
		}
	}
	if ifaceCount == 0 || peerCount == 0 {
		return ParsedProfile{}, fmt.Errorf("%w: wireguard profile must contain [Interface] and [Peer] sections", ErrInvalidProfile)
	}
	summary := endpoint
	if summary == "" {
		summary = address
	}
	return ParsedProfile{
		Format:          FormatWireGuard,
		SHA256:          sha,
		EndpointSummary: summary,
		InterfaceCount:  ifaceCount,
		PeerCount:       peerCount,
	}, nil
}

func parseSingBox(content, sha string) (ParsedProfile, error) {
	var doc map[string]any
	if err := json.Unmarshal([]byte(content), &doc); err != nil {
		return ParsedProfile{}, fmt.Errorf("%w: singbox profile must be valid JSON: %v", ErrInvalidProfile, err)
	}
	rawOutbounds, ok := doc["outbounds"]
	if !ok {
		return ParsedProfile{}, fmt.Errorf("%w: singbox profile missing outbounds field", ErrInvalidProfile)
	}
	outbounds, ok := rawOutbounds.([]any)
	if !ok || len(outbounds) == 0 {
		return ParsedProfile{}, fmt.Errorf("%w: singbox profile outbounds must be a non-empty array", ErrInvalidProfile)
	}
	summary := ""
	if first, ok := outbounds[0].(map[string]any); ok {
		server, _ := first["server"].(string)
		tag, _ := first["tag"].(string)
		if server != "" {
			if port, ok := first["server_port"].(float64); ok && port > 0 {
				summary = fmt.Sprintf("%s:%d", server, int(port))
			} else {
				summary = server
			}
		} else if tag != "" {
			summary = tag
		}
	}
	return ParsedProfile{
		Format:          FormatSingBox,
		SHA256:          sha,
		EndpointSummary: summary,
		OutboundCount:   len(outbounds),
	}, nil
}

func parseOpenVPN(content, sha string) (ParsedProfile, error) {
	var remoteCount int
	var firstRemote string
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if len(line) > 7 && strings.EqualFold(line[:7], "remote ") {
			target := strings.TrimSpace(line[7:])
			if target != "" {
				remoteCount++
				if firstRemote == "" {
					firstRemote = target
				}
			}
		}
	}
	if remoteCount == 0 {
		return ParsedProfile{}, fmt.Errorf("%w: openvpn profile must include at least one remote directive", ErrInvalidProfile)
	}
	return ParsedProfile{
		Format:          FormatOpenVPN,
		SHA256:          sha,
		EndpointSummary: firstRemote,
		RemoteCount:     remoteCount,
	}, nil
}

// RegisterRoutes mounts both canonical and alias routes behind auth.Guard RBAC middleware.
func (s *Service) RegisterRoutes(mux *http.ServeMux) {
	protected := s.guard.Middleware([]string{"operator", "admin"}, http.HandlerFunc(s.serveHTTP))
	for _, prefix := range []string{CanonicalRoute, AliasRoute} {
		mux.Handle(prefix+"/sessions", protected)
		mux.Handle(prefix+"/sessions/", protected)
		mux.Handle(prefix+"/import", protected)
		mux.Handle(prefix+"/templates", protected)
	}
}

func (s *Service) serveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok || strings.TrimSpace(principal.TenantID) == "" {
		auth.WriteJSONError(w, http.StatusUnauthorized, "unauthorized", "missing authenticated principal")
		return
	}

	if allowed, retryAfter := s.limiter.Allow(principal.TenantID); !allowed {
		secs := int(retryAfter.Seconds())
		if secs < 1 {
			secs = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		auth.WriteJSONError(w, http.StatusTooManyRequests, "rate_limited", "tenant rate limit exceeded")
		return
	}

	rel := stripKnownPrefix(r.URL.Path)
	switch {
	case rel == "/templates" && r.Method == http.MethodGet:
		s.handleListTemplates(w, r)
	case rel == "/import" && r.Method == http.MethodPost:
		s.handleImport(w, r, principal)
	case rel == "/sessions" && r.Method == http.MethodPost:
		s.handleCreateSession(w, r, principal)
	case rel == "/sessions" && r.Method == http.MethodGet:
		s.handleListSessions(w, r, principal)
	case strings.HasPrefix(rel, "/sessions/"):
		sessionID := strings.TrimSpace(strings.TrimPrefix(rel, "/sessions/"))
		if sessionID == "" || strings.Contains(sessionID, "/") {
			auth.WriteJSONError(w, http.StatusBadRequest, "invalid_session_id", "invalid session id path")
			return
		}
		switch r.Method {
		case http.MethodGet:
			s.handleGetSession(w, principal, sessionID)
		case http.MethodPatch:
			s.handlePatchSession(w, r, principal, sessionID)
		case http.MethodDelete:
			s.handleDeleteSession(w, r, principal, sessionID)
		default:
			auth.WriteJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		}
	default:
		auth.WriteJSONError(w, http.StatusNotFound, "not_found", "route not found")
	}
}

func stripKnownPrefix(path string) string {
	for _, prefix := range []string{CanonicalRoute, AliasRoute} {
		if strings.HasPrefix(path, prefix) {
			return strings.TrimPrefix(path, prefix)
		}
	}
	return path
}

func (s *Service) handleListTemplates(w http.ResponseWriter, r *http.Request) {
	formatFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	var templates []InteractiveTemplate
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketTemplates)
		if b == nil {
			return nil
		}
		prefix := []byte(globalTemplateScope + "\x00")
		c := b.Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var tpl InteractiveTemplate
			if err := json.Unmarshal(v, &tpl); err != nil {
				return err
			}
			if formatFilter != "" && tpl.ProfileFormat != formatFilter {
				continue
			}
			templates = append(templates, tpl)
		}
		return nil
	})
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "storage_error", "failed to read templates")
		return
	}
	if templates == nil {
		templates = []InteractiveTemplate{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"templates": templates})
}

type createSessionRequest struct {
	SessionID   string `json:"session_id"`
	TemplateID  string `json:"template_id,omitempty"`
	ConfigNotes string `json:"config_notes,omitempty"`
}

func (s *Service) handleCreateSession(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	body, err := readLimitedBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "invalid_body", "failed to read request body")
		return
	}
	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idemKey != "" {
		if rec, found, err := s.idem.Lookup(principal.TenantID, "f19_create_session", idemKey, body); err != nil {
			if errors.Is(err, idempotency.ErrConflict) {
				auth.WriteJSONError(w, http.StatusConflict, "idempotency_conflict", "idempotency key reused with different payload")
				return
			}
			auth.WriteJSONError(w, http.StatusInternalServerError, "idempotency_error", "idempotency lookup failed")
			return
		} else if found {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(rec.StatusCode)
			_, _ = w.Write(rec.ResponseBody)
			return
		}
	}

	var req createSessionRequest
	if err := json.Unmarshal(body, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "invalid_json", "malformed JSON request")
		return
	}
	req.SessionID = strings.TrimSpace(req.SessionID)
	if req.SessionID == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "missing_session_id", "session_id is required")
		return
	}

	now := s.nowFn()
	sess := OnboardingSession{
		TenantID:       principal.TenantID,
		SessionID:      req.SessionID,
		Stage:          StageDiscovered,
		TemplateID:     strings.TrimSpace(req.TemplateID),
		ConfigNotes:    strings.TrimSpace(req.ConfigNotes),
		DisclosureStep: stageOrder[StageDiscovered],
		Version:        1,
		CreatedAt:      now,
		UpdatedAt:      now,
	}

	err = s.db.Update(func(tx *bbolt.Tx) error {
		sb := tx.Bucket(bucketSessions)
		key := sessionKey(principal.TenantID, sess.SessionID)
		if existing := sb.Get(key); existing != nil {
			var prev OnboardingSession
			if err := json.Unmarshal(existing, &prev); err != nil {
				return err
			}
			if prev.DeletedAt != nil {
				return ErrSoftDeleted
			}
			return ErrVersionConflict
		}
		raw, err := json.Marshal(sess)
		if err != nil {
			return err
		}
		if err := sb.Put(key, raw); err != nil {
			return err
		}
		return s.appendOutboxEventTx(tx, sess, "session.created")
	})
	if err != nil {
		s.writeDomainError(w, err)
		return
	}

	respBytes, _ := json.Marshal(sess)
	if idemKey != "" {
		_ = s.idem.Save(principal.TenantID, "f19_create_session", idemKey, body, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(respBytes)
}

func (s *Service) handleListSessions(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var sessions []OnboardingSession
	err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketSessions)
		prefix := []byte(principal.TenantID + "\x00")
		c := b.Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var sess OnboardingSession
			if err := json.Unmarshal(v, &sess); err != nil {
				return err
			}
			if sess.DeletedAt != nil {
				continue
			}
			sessions = append(sessions, sess)
		}
		return nil
	})
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "storage_error", "failed to list sessions")
		return
	}
	if sessions == nil {
		sessions = []OnboardingSession{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": sessions})
}

func (s *Service) handleGetSession(w http.ResponseWriter, principal auth.Principal, sessionID string) {
	var sess OnboardingSession
	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(bucketSessions).Get(sessionKey(principal.TenantID, sessionID))
		if raw == nil {
			return ErrNotFound
		}
		if err := json.Unmarshal(raw, &sess); err != nil {
			return err
		}
		if sess.DeletedAt != nil {
			return ErrNotFound
		}
		return nil
	})
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sess)
}

type patchSessionRequest struct {
	TargetStage string `json:"target_stage,omitempty"`
	TemplateID  string `json:"template_id,omitempty"`
	ConfigNotes string `json:"config_notes,omitempty"`
	Version     int64  `json:"version"`
}

func (s *Service) handlePatchSession(w http.ResponseWriter, r *http.Request, principal auth.Principal, sessionID string) {
	body, err := readLimitedBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "invalid_body", "failed to read request body")
		return
	}
	var req patchSessionRequest
	if err := json.Unmarshal(body, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "invalid_json", "malformed JSON request")
		return
	}
	if req.Version < 1 {
		auth.WriteJSONError(w, http.StatusBadRequest, "missing_version", "version >= 1 is required for optimistic locking")
		return
	}

	var updated OnboardingSession
	err = s.db.Update(func(tx *bbolt.Tx) error {
		sb := tx.Bucket(bucketSessions)
		key := sessionKey(principal.TenantID, sessionID)
		raw := sb.Get(key)
		if raw == nil {
			return ErrNotFound
		}
		if err := json.Unmarshal(raw, &updated); err != nil {
			return err
		}
		if updated.DeletedAt != nil {
			return ErrSoftDeleted
		}
		if updated.Version != req.Version {
			return ErrVersionConflict
		}
		if req.TargetStage != "" {
			nextStage := strings.ToUpper(strings.TrimSpace(req.TargetStage))
			if err := ValidateStageTransition(updated.Stage, nextStage); err != nil {
				return err
			}
			updated.Stage = nextStage
			updated.DisclosureStep = stageOrder[nextStage]
		}
		if req.TemplateID != "" {
			updated.TemplateID = strings.TrimSpace(req.TemplateID)
		}
		if req.ConfigNotes != "" {
			updated.ConfigNotes = strings.TrimSpace(req.ConfigNotes)
		}
		updated.Version++
		updated.UpdatedAt = s.nowFn()

		enc, err := json.Marshal(updated)
		if err != nil {
			return err
		}
		if err := sb.Put(key, enc); err != nil {
			return err
		}
		return s.appendOutboxEventTx(tx, updated, "session.updated")
	})
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

type deleteSessionRequest struct {
	Version int64 `json:"version"`
}

func (s *Service) handleDeleteSession(w http.ResponseWriter, r *http.Request, principal auth.Principal, sessionID string) {
	body, err := readLimitedBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "invalid_body", "failed to read request body")
		return
	}
	var req deleteSessionRequest
	if len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			auth.WriteJSONError(w, http.StatusBadRequest, "invalid_json", "malformed JSON request")
			return
		}
	}
	if vStr := strings.TrimSpace(r.URL.Query().Get("version")); vStr != "" && req.Version == 0 {
		v, err := strconv.ParseInt(vStr, 10, 64)
		if err != nil || v < 1 {
			auth.WriteJSONError(w, http.StatusBadRequest, "invalid_version", "version query parameter must be >= 1")
			return
		}
		req.Version = v
	}

	var deleted OnboardingSession
	err = s.db.Update(func(tx *bbolt.Tx) error {
		sb := tx.Bucket(bucketSessions)
		key := sessionKey(principal.TenantID, sessionID)
		raw := sb.Get(key)
		if raw == nil {
			return ErrNotFound
		}
		if err := json.Unmarshal(raw, &deleted); err != nil {
			return err
		}
		if deleted.DeletedAt != nil {
			return ErrSoftDeleted
		}
		if req.Version > 0 && deleted.Version != req.Version {
			return ErrVersionConflict
		}
		now := s.nowFn()
		deleted.DeletedAt = &now
		deleted.Version++
		deleted.UpdatedAt = now
		enc, err := json.Marshal(deleted)
		if err != nil {
			return err
		}
		if err := sb.Put(key, enc); err != nil {
			return err
		}
		return s.appendOutboxEventTx(tx, deleted, "session.deleted")
	})
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, deleted)
}

type importProfileRequest struct {
	SessionID  string `json:"session_id"`
	Format     string `json:"format,omitempty"`
	Profile    string `json:"profile"`
	TemplateID string `json:"template_id,omitempty"`
	Version    int64  `json:"version,omitempty"`
}

func (s *Service) handleImport(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	body, err := readLimitedBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "invalid_body", "failed to read request body")
		return
	}
	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idemKey != "" {
		if rec, found, err := s.idem.Lookup(principal.TenantID, "f19_import_profile", idemKey, body); err != nil {
			if errors.Is(err, idempotency.ErrConflict) {
				auth.WriteJSONError(w, http.StatusConflict, "idempotency_conflict", "idempotency key reused with different payload")
				return
			}
			auth.WriteJSONError(w, http.StatusInternalServerError, "idempotency_error", "idempotency lookup failed")
			return
		} else if found {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(rec.StatusCode)
			_, _ = w.Write(rec.ResponseBody)
			return
		}
	}

	var req importProfileRequest
	if err := json.Unmarshal(body, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "invalid_json", "malformed JSON request")
		return
	}
	req.SessionID = strings.TrimSpace(req.SessionID)
	if req.SessionID == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "missing_session_id", "session_id is required")
		return
	}
	parsed, err := ParseProfile(req.Format, req.Profile)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "invalid_profile", err.Error())
		return
	}

	now := s.nowFn()
	var sess OnboardingSession
	statusCode := http.StatusOK
	err = s.db.Update(func(tx *bbolt.Tx) error {
		sb := tx.Bucket(bucketSessions)
		key := sessionKey(principal.TenantID, req.SessionID)
		existing := sb.Get(key)
		if existing == nil {
			statusCode = http.StatusCreated
			sess = OnboardingSession{
				TenantID:        principal.TenantID,
				SessionID:       req.SessionID,
				Stage:           StageImported,
				TemplateID:      strings.TrimSpace(req.TemplateID),
				ProfileFormat:   parsed.Format,
				ProfileSHA256:   parsed.SHA256,
				EndpointSummary: parsed.EndpointSummary,
				DisclosureStep:  stageOrder[StageImported],
				Version:         1,
				CreatedAt:       now,
				UpdatedAt:       now,
			}
		} else {
			if err := json.Unmarshal(existing, &sess); err != nil {
				return err
			}
			if sess.DeletedAt != nil {
				return ErrSoftDeleted
			}
			if req.Version > 0 && sess.Version != req.Version {
				return ErrVersionConflict
			}
			if err := ValidateStageTransition(sess.Stage, StageImported); err != nil {
				return err
			}
			sess.Stage = StageImported
			sess.DisclosureStep = stageOrder[StageImported]
			if req.TemplateID != "" {
				sess.TemplateID = strings.TrimSpace(req.TemplateID)
			}
			sess.ProfileFormat = parsed.Format
			sess.ProfileSHA256 = parsed.SHA256
			sess.EndpointSummary = parsed.EndpointSummary
			sess.Version++
			sess.UpdatedAt = now
		}

		raw, err := json.Marshal(sess)
		if err != nil {
			return err
		}
		if err := sb.Put(key, raw); err != nil {
			return err
		}
		return s.appendOutboxEventTx(tx, sess, "profile.imported")
	})
	if err != nil {
		s.writeDomainError(w, err)
		return
	}

	resp := map[string]any{
		"session": sess,
		"parsed":  parsed,
	}
	respBytes, _ := json.Marshal(resp)
	if idemKey != "" {
		_ = s.idem.Save(principal.TenantID, "f19_import_profile", idemKey, body, statusCode, respBytes, idempotency.DefaultTTL)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_, _ = w.Write(respBytes)
}

func (s *Service) appendOutboxEventTx(tx *bbolt.Tx, sess OnboardingSession, action string) error {
	now := s.nowFn()
	eventID := vcrypto.SHA256Hex([]byte(fmt.Sprintf("%s|%s|%d|%s|%d", sess.TenantID, sess.SessionID, sess.Version, action, now.UnixNano())))
	data := map[string]any{
		"action":         action,
		"tenant_id":      sess.TenantID,
		"session_id":     sess.SessionID,
		"stage":          sess.Stage,
		"profile_format": sess.ProfileFormat,
		"profile_sha256": sess.ProfileSHA256,
		"version":        sess.Version,
	}
	dataBytes, err := json.Marshal(data)
	if err != nil {
		return err
	}
	sig, _ := vcrypto.SignHMACSHA256(s.eventKey, dataBytes)
	env := CloudEventEnvelope{
		SpecVersion:     "1.0",
		ID:              eventID,
		Type:            CloudEventType,
		Source:          CanonicalRoute,
		Subject:         sess.TenantID + "/" + sess.SessionID,
		Time:            now,
		DataContentType: "application/json",
		Data:            data,
		Signature:       sig,
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return err
	}
	outboxKey := []byte(fmt.Sprintf("%s\x00%020d\x00%s", sess.TenantID, now.UnixNano(), eventID))
	return tx.Bucket(bucketOutbox).Put(outboxKey, raw)
}

func (s *Service) writeDomainError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrNotFound):
		auth.WriteJSONError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, ErrSoftDeleted):
		auth.WriteJSONError(w, http.StatusConflict, "session_deleted", err.Error())
	case errors.Is(err, ErrVersionConflict):
		auth.WriteJSONError(w, http.StatusConflict, "version_conflict", err.Error())
	case errors.Is(err, ErrInvalidTransition):
		auth.WriteJSONError(w, http.StatusConflict, "invalid_transition", err.Error())
	case errors.Is(err, ErrInvalidProfile):
		auth.WriteJSONError(w, http.StatusBadRequest, "invalid_profile", err.Error())
	default:
		auth.WriteJSONError(w, http.StatusInternalServerError, "internal_error", "unexpected storage error")
	}
}

func sessionKey(tenantID, sessionID string) []byte {
	return []byte(tenantID + "\x00" + sessionID)
}

func templateKey(scope, templateID string) []byte {
	return []byte(scope + "\x00" + templateID)
}

func readLimitedBody(r *http.Request) ([]byte, error) {
	defer r.Body.Close()
	return io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes))
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "marshal_error", "failed to serialize response")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}
