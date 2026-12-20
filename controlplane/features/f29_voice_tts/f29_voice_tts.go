// Package f29_voice_tts implements R28-F29: R02 Multilingual TTS & R10 Voice Command Mode.
// Contract: contracts.audio.tts.http.v1 (OWN-09)
// CloudEvent: com.aether.r28.r02_multilingual_tts_r10_voice_command_mode.v1
package f29_voice_tts

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.etcd.io/bbolt"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/resilienthttp"
)

const (
	// CanonicalRoute is the primary R28-F29 HTTP route prefix.
	CanonicalRoute = "/api/v2/vipro_vpn/r02-multilingual-tts-r10-voice-command-mode"
	// AliasRoute is the short alias HTTP route prefix.
	AliasRoute = "/api/v2/voice/multimodal"
	// ContractID identifies the service contract.
	ContractID = "contracts.audio.tts.http.v1"
	// CloudEventType identifies R28-F29 CloudEvents payloads.
	CloudEventType = "com.aether.r28.r02_multilingual_tts_r10_voice_command_mode.v1"
	// ProviderCode identifies the upstream TTS/voice provider.
	ProviderCode = "OWN-09"
	// ProviderUnavailable is emitted when OWN-09 cannot respond synchronously.
	ProviderUnavailable = "OWN09_PROVIDER_UNAVAILABLE"
	// ProviderDelivered is emitted when OWN-09 accepts the synthesis request.
	ProviderDelivered = "OWN09_SYNTHESIZED"

	// Session statuses.
	StatusActive           = "ACTIVE"
	StatusSynthesized      = "SYNTHESIZED"
	StatusDegradedFallback = "DEGRADED_FALLBACK"
	StatusCompleted        = "COMPLETED"
	StatusDeleted          = "DELETED"

	// Voice command statuses.
	CmdStatusParsed   = "PARSED"
	CmdStatusExecuted = "EXECUTED"
	CmdStatusDeleted  = "DELETED"

	// Supported codecs.
	CodecPCM16  = "pcm_16khz"
	CodecOpus24 = "opus_24khz"
	CodecOpus48 = "opus_48khz"

	defaultVADEngine       = "silero-vad-v5"
	defaultVADThreshold    = 0.50
	defaultSilenceDuration = 450
	defaultVoiceID         = "default-neural"
	defaultFrameDurationMs = 20
	maxBodyBytes           = 1 << 20 // 1 MiB
	maxTextBytes           = 8192
	idemScopeSession       = "f29:audio_session"
	idemScopeCommand       = "f29:voice_command"
)

var (
	bucketSessions = []byte("f29_audio_media_sessions")
	bucketCommands = []byte("f29_voice_commands")

	supportedLocales = map[string]bool{
		"en-US": true,
		"hi-IN": true,
		"es-ES": true,
		"fr-FR": true,
		"de-DE": true,
		"ja-JP": true,
		"ar-SA": true,
	}

	codecSampleRates = map[string]int{
		CodecPCM16:  16000,
		CodecOpus24: 24000,
		CodecOpus48: 48000,
	}

	readRoles  = []string{"viewer", "operator", "admin"}
	writeRoles = []string{"operator", "admin"}

	// ErrNotFound indicates a requested record does not exist for the tenant.
	ErrNotFound = errors.New("audio session not found")
	// ErrVersionConflict indicates an optimistic locking version mismatch.
	ErrVersionConflict = errors.New("version conflict")
	// ErrDeleted indicates a soft-deleted record cannot be mutated or resurrected.
	ErrDeleted = errors.New("audio session is deleted")
)

// Config configures a Service instance.
type Config struct {
	DB              *bbolt.DB
	Guard           *auth.Guard
	SigningKey      []byte
	ProviderURL     string
	ProviderClient  *resilienthttp.Client
	Limiter         *ratelimit.Limiter
	AllowLoopback   bool
	ProviderTimeout time.Duration
}

// VADMetadata captures Silero VAD endpointing metadata.
type VADMetadata struct {
	Engine            string  `json:"engine"`
	Threshold         float64 `json:"threshold"`
	SilenceDurationMs int     `json:"silence_duration_ms"`
	SpeechDetected    bool    `json:"speech_detected"`
	EndpointReached   bool    `json:"endpoint_reached"`
}

// AudioChunkReceipt represents a single streaming PCM/Opus chunk with HMAC-SHA256 receipt.
type AudioChunkReceipt struct {
	Seq           int    `json:"seq"`
	Codec         string `json:"codec"`
	SampleRateHz  int    `json:"sample_rate_hz"`
	FrameMs       int    `json:"frame_ms"`
	ByteLength    int    `json:"byte_length"`
	SHA256        string `json:"sha256"`
	HMACSignature string `json:"hmac_signature"`
}

// VoiceCommand represents a parsed R10 voice command tied to an audio session.
type VoiceCommand struct {
	CommandID        string     `json:"command_id"`
	SessionID        string     `json:"session_id"`
	TenantID         string     `json:"tenant_id"`
	ActorID          string     `json:"actor_id"`
	Locale           string     `json:"locale"`
	Transcript       string     `json:"transcript"`
	Intent           string     `json:"intent"`
	TargetRegion     string     `json:"target_region,omitempty"`
	Confidence       float64    `json:"confidence"`
	VADEndpointMs    int        `json:"vad_endpoint_ms"`
	ChunkReceiptHMAC string     `json:"chunk_receipt_hmac"`
	IdempotencyKey   string     `json:"idempotency_key,omitempty"`
	AuditChecksum    string     `json:"audit_checksum"`
	Status           string     `json:"status"`
	Version          int64      `json:"version"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
	DeletedAt        *time.Time `json:"deleted_at,omitempty"`
}

// AudioMediaSession mirrors vipro_vpn_audio_media_sessions_f29 for durable bbolt persistence.
type AudioMediaSession struct {
	SessionID            string              `json:"session_id"`
	TenantID             string              `json:"tenant_id"`
	ActorID              string              `json:"actor_id"`
	Status               string              `json:"status"`
	Locale               string              `json:"locale"`
	VoiceID              string              `json:"voice_id"`
	InputText            string              `json:"input_text"`
	Codec                string              `json:"codec"`
	SampleRateHz         int                 `json:"sample_rate_hz"`
	FrameDurationMs      int                 `json:"frame_duration_ms"`
	ChunkCount           int                 `json:"chunk_count"`
	Chunks               []AudioChunkReceipt `json:"chunks"`
	VAD                  VADMetadata         `json:"vad"`
	ReceiptHMACSHA256    string              `json:"receipt_hmac_sha256"`
	ProviderCode         string              `json:"provider_code"`
	ProviderStatus       string              `json:"provider_status"`
	DegradedFallbackUsed bool                `json:"degraded_fallback_used"`
	ContractID           string              `json:"contract_id"`
	CloudEventType       string              `json:"cloud_event_type"`
	IdempotencyKey       string              `json:"idempotency_key,omitempty"`
	AuditChecksum        string              `json:"audit_checksum"`
	Commands             []VoiceCommand      `json:"commands,omitempty"`
	Version              int64               `json:"version"`
	CreatedAt            time.Time           `json:"created_at"`
	UpdatedAt            time.Time           `json:"updated_at"`
	DeletedAt            *time.Time          `json:"deleted_at,omitempty"`
}

// CreateSessionRequest is the payload accepted by POST.
type CreateSessionRequest struct {
	SessionID         string  `json:"session_id,omitempty"`
	Locale            string  `json:"locale"`
	VoiceID           string  `json:"voice_id,omitempty"`
	InputText         string  `json:"input_text"`
	Codec             string  `json:"codec,omitempty"`
	FrameDurationMs   int     `json:"frame_duration_ms,omitempty"`
	VADThreshold      float64 `json:"vad_threshold,omitempty"`
	SilenceDurationMs int     `json:"silence_duration_ms,omitempty"`
	Transcript        string  `json:"transcript,omitempty"`
}

// UpdateSessionRequest is the payload accepted by PATCH.
type UpdateSessionRequest struct {
	Version           int64   `json:"version"`
	Locale            string  `json:"locale,omitempty"`
	VoiceID           string  `json:"voice_id,omitempty"`
	InputText         string  `json:"input_text,omitempty"`
	Status            string  `json:"status,omitempty"`
	VADThreshold      float64 `json:"vad_threshold,omitempty"`
	SilenceDurationMs int     `json:"silence_duration_ms,omitempty"`
}

// VoiceCommandRequest is the payload accepted by POST /{id}/commands.
type VoiceCommandRequest struct {
	Transcript    string `json:"transcript"`
	Locale        string `json:"locale,omitempty"`
	VADEndpointMs int    `json:"vad_endpoint_ms,omitempty"`
}

// DeleteRequest optionally supplies the expected version for optimistic locking.
type DeleteRequest struct {
	Version int64 `json:"version"`
}

// Service implements the R28-F29 HTTP API backed by ACID bbolt storage.
type Service struct {
	db              *bbolt.DB
	guard           *auth.Guard
	idem            *idempotency.Store
	limiter         *ratelimit.Limiter
	signingKey      []byte
	providerURL     string
	providerClient  *resilienthttp.Client
	providerTimeout time.Duration
}

// NewService initializes durable bbolt buckets and foundation components.
func NewService(cfg Config) (*Service, error) {
	if cfg.DB == nil {
		return nil, errors.New("bbolt db is required")
	}
	if cfg.Guard == nil {
		return nil, errors.New("auth guard is required")
	}
	if len(cfg.SigningKey) == 0 {
		return nil, errors.New("signing key is required")
	}

	idemStore, err := idempotency.NewStore(cfg.DB)
	if err != nil {
		return nil, fmt.Errorf("init idempotency store: %w", err)
	}

	if err := cfg.DB.Update(func(tx *bbolt.Tx) error {
		if _, err := tx.CreateBucketIfNotExists(bucketSessions); err != nil {
			return err
		}
		if _, err := tx.CreateBucketIfNotExists(bucketCommands); err != nil {
			return err
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("init bbolt buckets: %w", err)
	}

	limiter := cfg.Limiter
	if limiter == nil {
		limiter = ratelimit.NewLimiter(60, 60)
	}

	client := cfg.ProviderClient
	if client == nil {
		client = resilienthttp.NewClient(resilienthttp.Config{
			ProviderCode:         "OWN09",
			ConnectTimeout:       1500 * time.Millisecond,
			RequestTimeout:       5 * time.Second,
			MaxRetries:           3,
			FailureLimit:         5,
			Window:               30 * time.Second,
			BaseBackoff:          50 * time.Millisecond,
			AllowLoopbackForTest: cfg.AllowLoopback,
		})
	}

	timeout := cfg.ProviderTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	return &Service{
		db:              cfg.DB,
		guard:           cfg.Guard,
		idem:            idemStore,
		limiter:         limiter,
		signingKey:      append([]byte(nil), cfg.SigningKey...),
		providerURL:     strings.TrimSpace(cfg.ProviderURL),
		providerClient:  client,
		providerTimeout: timeout,
	}, nil
}

// RegisterRoutes mounts both the canonical and alias routes on mux, wrapped by auth.Guard.Middleware.
func (s *Service) RegisterRoutes(mux *http.ServeMux) {
	mux.Handle(CanonicalRoute, s.authDispatch(http.HandlerFunc(s.handleCollection)))
	mux.Handle(CanonicalRoute+"/", s.authDispatch(http.HandlerFunc(s.handleItem)))
	mux.Handle(AliasRoute, s.authDispatch(http.HandlerFunc(s.handleCollection)))
	mux.Handle(AliasRoute+"/", s.authDispatch(http.HandlerFunc(s.handleItem)))
}

// Handler returns an http.Handler with both canonical and alias routes registered.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	return mux
}

func (s *Service) authDispatch(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		allowed := readRoles
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			allowed = writeRoles
		}
		s.guard.Middleware(allowed, next).ServeHTTP(w, r)
	})
}

func (s *Service) handleCollection(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok || principal.TenantID == "" {
		auth.WriteJSONError(w, http.StatusUnauthorized, "unauthorized", "missing authenticated principal")
		return
	}
	if !s.allowRate(w, principal.TenantID) {
		return
	}

	switch r.Method {
	case http.MethodGet:
		s.listSessions(w, principal.TenantID, strings.TrimSpace(r.URL.Query().Get("locale")))
	case http.MethodPost:
		s.createSession(w, r, principal)
	default:
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
	}
}

func (s *Service) handleItem(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok || principal.TenantID == "" {
		auth.WriteJSONError(w, http.StatusUnauthorized, "unauthorized", "missing authenticated principal")
		return
	}
	if !s.allowRate(w, principal.TenantID) {
		return
	}

	sessionID, subResource := parseItemPath(r.URL.Path)
	if sessionID == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "invalid_session_id", "session_id is required")
		return
	}

	if subResource == "commands" {
		if r.Method != http.MethodPost {
			auth.WriteJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
			return
		}
		s.createVoiceCommand(w, r, principal, sessionID)
		return
	}
	if subResource != "" {
		auth.WriteJSONError(w, http.StatusNotFound, "not_found", "unknown sub-resource")
		return
	}

	switch r.Method {
	case http.MethodGet:
		s.getSession(w, principal.TenantID, sessionID)
	case http.MethodPatch:
		s.updateSession(w, r, principal, sessionID)
	case http.MethodDelete:
		s.deleteSession(w, r, principal, sessionID)
	default:
		auth.WriteJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
	}
}

func (s *Service) createSession(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	bodyBytes, err := readLimitedBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "invalid_body", err.Error())
		return
	}

	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idemKey != "" {
		if replayed := s.tryReplay(w, principal.TenantID, idemScopeSession, idemKey, bodyBytes); replayed {
			return
		}
	}

	var req CreateSessionRequest
	if err := json.Unmarshal(bodyBytes, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "invalid_json", "invalid JSON payload")
		return
	}

	locale := strings.TrimSpace(req.Locale)
	if !supportedLocales[locale] {
		auth.WriteJSONError(w, http.StatusBadRequest, "unsupported_locale", "locale must be one of en-US, hi-IN, es-ES, fr-FR, de-DE, ja-JP, ar-SA")
		return
	}

	inputText := strings.TrimSpace(req.InputText)
	if inputText == "" || len(inputText) > maxTextBytes {
		auth.WriteJSONError(w, http.StatusBadRequest, "invalid_input_text", "input_text is required and must be <= 8192 bytes")
		return
	}

	codec := strings.TrimSpace(req.Codec)
	if codec == "" {
		codec = CodecOpus24
	}
	sampleRate, ok := codecSampleRates[codec]
	if !ok {
		auth.WriteJSONError(w, http.StatusBadRequest, "unsupported_codec", "codec must be one of pcm_16khz, opus_24khz, opus_48khz")
		return
	}

	voiceID := strings.TrimSpace(req.VoiceID)
	if voiceID == "" {
		voiceID = defaultVoiceID
	}
	frameMs := req.FrameDurationMs
	if frameMs <= 0 {
		frameMs = defaultFrameDurationMs
	}
	vadThreshold := req.VADThreshold
	if vadThreshold <= 0 || vadThreshold > 1.0 {
		vadThreshold = defaultVADThreshold
	}
	silenceMs := req.SilenceDurationMs
	if silenceMs <= 0 {
		silenceMs = defaultSilenceDuration
	}

	sessionID := strings.TrimSpace(req.SessionID)
	if sessionID == "" {
		sessionID = newID("aud")
	}

	now := time.Now().UTC()
	chunks, receiptHMAC, err := s.buildChunkReceipts(sessionID, principal.TenantID, locale, codec, sampleRate, frameMs, inputText)
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "signing_error", "failed to sign audio chunk receipts")
		return
	}

	status, providerStatus, degraded := s.dispatchOWN09(r.Context(), sessionID, principal.TenantID, locale, codec, inputText, receiptHMAC)

	sess := AudioMediaSession{
		SessionID:       sessionID,
		TenantID:        principal.TenantID,
		ActorID:         principal.ActorID,
		Status:          status,
		Locale:          locale,
		VoiceID:         voiceID,
		InputText:       inputText,
		Codec:           codec,
		SampleRateHz:    sampleRate,
		FrameDurationMs: frameMs,
		ChunkCount:      len(chunks),
		Chunks:          chunks,
		VAD: VADMetadata{
			Engine:            defaultVADEngine,
			Threshold:         vadThreshold,
			SilenceDurationMs: silenceMs,
			SpeechDetected:    true,
			EndpointReached:   true,
		},
		ReceiptHMACSHA256:    receiptHMAC,
		ProviderCode:         ProviderCode,
		ProviderStatus:       providerStatus,
		DegradedFallbackUsed: degraded,
		ContractID:           ContractID,
		CloudEventType:       CloudEventType,
		IdempotencyKey:       idemKey,
		Version:              1,
		CreatedAt:            now,
		UpdatedAt:            now,
	}

	if strings.TrimSpace(req.Transcript) != "" {
		cmd, err := s.buildVoiceCommand(sessionID, principal, locale, req.Transcript, silenceMs, "")
		if err != nil {
			auth.WriteJSONError(w, http.StatusInternalServerError, "command_signing_error", "failed to sign voice command receipt")
			return
		}
		sess.Commands = []VoiceCommand{cmd}
	}

	sess.AuditChecksum = computeSessionChecksum(sess)

	err = s.db.Update(func(tx *bbolt.Tx) error {
		sb := tx.Bucket(bucketSessions)
		key := sessionKey(principal.TenantID, sess.SessionID)
		if existing := sb.Get(key); existing != nil {
			return ErrVersionConflict
		}
		raw, err := json.Marshal(sess)
		if err != nil {
			return err
		}
		if err := sb.Put(key, raw); err != nil {
			return err
		}
		cb := tx.Bucket(bucketCommands)
		for _, cmd := range sess.Commands {
			cmdRaw, err := json.Marshal(cmd)
			if err != nil {
				return err
			}
			if err := cb.Put(commandKey(principal.TenantID, cmd.SessionID, cmd.CommandID), cmdRaw); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrVersionConflict) {
			auth.WriteJSONError(w, http.StatusConflict, "session_exists", "audio session already exists")
			return
		}
		auth.WriteJSONError(w, http.StatusInternalServerError, "storage_error", "failed to persist audio session")
		return
	}

	respBytes, err := json.Marshal(sess)
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "marshal_error", "failed to encode response")
		return
	}
	if idemKey != "" {
		_ = s.idem.Save(principal.TenantID, idemScopeSession, idemKey, bodyBytes, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) listSessions(w http.ResponseWriter, tenantID, localeFilter string) {
	items := make([]AudioMediaSession, 0)
	prefix := []byte(tenantID + "\x00")
	err := s.db.View(func(tx *bbolt.Tx) error {
		c := tx.Bucket(bucketSessions).Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var sess AudioMediaSession
			if err := json.Unmarshal(v, &sess); err != nil {
				return err
			}
			if sess.DeletedAt != nil || sess.Status == StatusDeleted {
				continue
			}
			if localeFilter != "" && sess.Locale != localeFilter {
				continue
			}
			items = append(items, sess)
		}
		return nil
	})
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "storage_error", "failed to list audio sessions")
		return
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].CreatedAt.After(items[j].CreatedAt)
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"sessions": items,
		"count":    len(items),
	})
}

func (s *Service) getSession(w http.ResponseWriter, tenantID, sessionID string) {
	var sess AudioMediaSession
	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(bucketSessions).Get(sessionKey(tenantID, sessionID))
		if raw == nil {
			return ErrNotFound
		}
		if err := json.Unmarshal(raw, &sess); err != nil {
			return err
		}
		if sess.DeletedAt != nil || sess.Status == StatusDeleted {
			return ErrDeleted
		}
		sess.Commands = loadCommandsTx(tx, tenantID, sessionID)
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, ErrDeleted) {
			auth.WriteJSONError(w, http.StatusNotFound, "not_found", "audio session not found")
			return
		}
		auth.WriteJSONError(w, http.StatusInternalServerError, "storage_error", "failed to read audio session")
		return
	}
	writeJSON(w, http.StatusOK, sess)
}

func (s *Service) updateSession(w http.ResponseWriter, r *http.Request, principal auth.Principal, sessionID string) {
	bodyBytes, err := readLimitedBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "invalid_body", err.Error())
		return
	}

	var req UpdateSessionRequest
	if err := json.Unmarshal(bodyBytes, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "invalid_json", "invalid JSON payload")
		return
	}
	if req.Version <= 0 {
		auth.WriteJSONError(w, http.StatusBadRequest, "version_required", "positive version is required for optimistic locking")
		return
	}
	if req.Locale != "" && !supportedLocales[strings.TrimSpace(req.Locale)] {
		auth.WriteJSONError(w, http.StatusBadRequest, "unsupported_locale", "locale is not supported")
		return
	}
	if req.Status == StatusDeleted {
		auth.WriteJSONError(w, http.StatusBadRequest, "invalid_status", "use DELETE to soft-delete a session")
		return
	}

	var updated AudioMediaSession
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
		if updated.DeletedAt != nil || updated.Status == StatusDeleted {
			return ErrDeleted
		}
		if updated.Version != req.Version {
			return ErrVersionConflict
		}

		if l := strings.TrimSpace(req.Locale); l != "" {
			updated.Locale = l
		}
		if v := strings.TrimSpace(req.VoiceID); v != "" {
			updated.VoiceID = v
		}
		if t := strings.TrimSpace(req.InputText); t != "" {
			if len(t) > maxTextBytes {
				return errors.New("input_text exceeds limit")
			}
			updated.InputText = t
			chunks, receiptHMAC, err := s.buildChunkReceipts(updated.SessionID, principal.TenantID, updated.Locale, updated.Codec, updated.SampleRateHz, updated.FrameDurationMs, updated.InputText)
			if err != nil {
				return err
			}
			updated.Chunks = chunks
			updated.ChunkCount = len(chunks)
			updated.ReceiptHMACSHA256 = receiptHMAC
		}
		if st := strings.TrimSpace(req.Status); st != "" {
			updated.Status = st
		}
		if req.VADThreshold > 0 && req.VADThreshold <= 1.0 {
			updated.VAD.Threshold = req.VADThreshold
		}
		if req.SilenceDurationMs > 0 {
			updated.VAD.SilenceDurationMs = req.SilenceDurationMs
		}

		updated.Version++
		updated.UpdatedAt = time.Now().UTC()
		updated.AuditChecksum = computeSessionChecksum(updated)

		newRaw, err := json.Marshal(updated)
		if err != nil {
			return err
		}
		return sb.Put(key, newRaw)
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrNotFound):
			auth.WriteJSONError(w, http.StatusNotFound, "not_found", "audio session not found")
		case errors.Is(err, ErrDeleted):
			auth.WriteJSONError(w, http.StatusGone, "session_deleted", "soft-deleted audio session cannot be modified or resurrected")
		case errors.Is(err, ErrVersionConflict):
			auth.WriteJSONError(w, http.StatusConflict, "version_conflict", "optimistic locking version conflict")
		default:
			auth.WriteJSONError(w, http.StatusInternalServerError, "storage_error", "failed to update audio session")
		}
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Service) deleteSession(w http.ResponseWriter, r *http.Request, principal auth.Principal, sessionID string) {
	var expectedVersion int64
	if r.Body != nil {
		bodyBytes, err := readLimitedBody(r)
		if err == nil && len(bytes.TrimSpace(bodyBytes)) > 0 {
			var req DeleteRequest
			if jsonErr := json.Unmarshal(bodyBytes, &req); jsonErr != nil {
				auth.WriteJSONError(w, http.StatusBadRequest, "invalid_json", "invalid JSON payload")
				return
			}
			expectedVersion = req.Version
		}
	}

	var deleted AudioMediaSession
	err := s.db.Update(func(tx *bbolt.Tx) error {
		sb := tx.Bucket(bucketSessions)
		key := sessionKey(principal.TenantID, sessionID)
		raw := sb.Get(key)
		if raw == nil {
			return ErrNotFound
		}
		if err := json.Unmarshal(raw, &deleted); err != nil {
			return err
		}
		if deleted.DeletedAt != nil || deleted.Status == StatusDeleted {
			return ErrDeleted
		}
		if expectedVersion > 0 && deleted.Version != expectedVersion {
			return ErrVersionConflict
		}
		now := time.Now().UTC()
		deleted.Status = StatusDeleted
		deleted.DeletedAt = &now
		deleted.UpdatedAt = now
		deleted.Version++
		deleted.AuditChecksum = computeSessionChecksum(deleted)

		newRaw, err := json.Marshal(deleted)
		if err != nil {
			return err
		}
		return sb.Put(key, newRaw)
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrNotFound):
			auth.WriteJSONError(w, http.StatusNotFound, "not_found", "audio session not found")
		case errors.Is(err, ErrDeleted):
			auth.WriteJSONError(w, http.StatusGone, "session_deleted", "audio session already deleted")
		case errors.Is(err, ErrVersionConflict):
			auth.WriteJSONError(w, http.StatusConflict, "version_conflict", "optimistic locking version conflict")
		default:
			auth.WriteJSONError(w, http.StatusInternalServerError, "storage_error", "failed to delete audio session")
		}
		return
	}
	writeJSON(w, http.StatusOK, deleted)
}

func (s *Service) createVoiceCommand(w http.ResponseWriter, r *http.Request, principal auth.Principal, sessionID string) {
	bodyBytes, err := readLimitedBody(r)
	if err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "invalid_body", err.Error())
		return
	}

	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idemKey != "" {
		if replayed := s.tryReplay(w, principal.TenantID, idemScopeCommand, idemKey, bodyBytes); replayed {
			return
		}
	}

	var req VoiceCommandRequest
	if err := json.Unmarshal(bodyBytes, &req); err != nil {
		auth.WriteJSONError(w, http.StatusBadRequest, "invalid_json", "invalid JSON payload")
		return
	}
	transcript := strings.TrimSpace(req.Transcript)
	if transcript == "" {
		auth.WriteJSONError(w, http.StatusBadRequest, "invalid_transcript", "transcript is required")
		return
	}

	var cmd VoiceCommand
	err = s.db.Update(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(bucketSessions).Get(sessionKey(principal.TenantID, sessionID))
		if raw == nil {
			return ErrNotFound
		}
		var sess AudioMediaSession
		if err := json.Unmarshal(raw, &sess); err != nil {
			return err
		}
		if sess.DeletedAt != nil || sess.Status == StatusDeleted {
			return ErrDeleted
		}

		locale := strings.TrimSpace(req.Locale)
		if locale == "" {
			locale = sess.Locale
		}
		if !supportedLocales[locale] {
			return fmt.Errorf("unsupported locale: %s", locale)
		}

		built, err := s.buildVoiceCommand(sessionID, principal, locale, transcript, req.VADEndpointMs, idemKey)
		if err != nil {
			return err
		}
		cmd = built

		cmdRaw, err := json.Marshal(cmd)
		if err != nil {
			return err
		}
		return tx.Bucket(bucketCommands).Put(commandKey(principal.TenantID, sessionID, cmd.CommandID), cmdRaw)
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrNotFound):
			auth.WriteJSONError(w, http.StatusNotFound, "not_found", "audio session not found")
		case errors.Is(err, ErrDeleted):
			auth.WriteJSONError(w, http.StatusGone, "session_deleted", "cannot attach voice command to deleted session")
		default:
			auth.WriteJSONError(w, http.StatusBadRequest, "command_error", err.Error())
		}
		return
	}

	respBytes, err := json.Marshal(cmd)
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "marshal_error", "failed to encode response")
		return
	}
	if idemKey != "" {
		_ = s.idem.Save(principal.TenantID, idemScopeCommand, idemKey, bodyBytes, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) buildChunkReceipts(sessionID, tenantID, locale, codec string, sampleRate, frameMs int, text string) ([]AudioChunkReceipt, string, error) {
	raw := []byte(text)
	chunkSize := 64
	if len(raw) == 0 {
		return nil, "", errors.New("empty text")
	}
	count := (len(raw) + chunkSize - 1) / chunkSize
	chunks := make([]AudioChunkReceipt, 0, count)
	var aggregate strings.Builder
	for i := 0; i < count; i++ {
		start := i * chunkSize
		end := start + chunkSize
		if end > len(raw) {
			end = len(raw)
		}
		segment := raw[start:end]
		segHash := crypto.SHA256Hex(segment)
		payload := []byte(fmt.Sprintf("%s|%s|%s|%s|%d|%s", sessionID, tenantID, locale, codec, i, segHash))
		sig, err := crypto.SignHMACSHA256(s.signingKey, payload)
		if err != nil {
			return nil, "", err
		}
		chunks = append(chunks, AudioChunkReceipt{
			Seq:           i,
			Codec:         codec,
			SampleRateHz:  sampleRate,
			FrameMs:       frameMs,
			ByteLength:    len(segment),
			SHA256:        segHash,
			HMACSignature: sig,
		})
		aggregate.WriteString(sig)
	}
	receiptHMAC, err := crypto.SignHMACSHA256(s.signingKey, []byte(aggregate.String()))
	if err != nil {
		return nil, "", err
	}
	return chunks, receiptHMAC, nil
}

// VerifyChunkReceipt verifies the HMAC-SHA256 signature on an AudioChunkReceipt.
func (s *Service) VerifyChunkReceipt(sessionID, tenantID, locale string, chunk AudioChunkReceipt) bool {
	payload := []byte(fmt.Sprintf("%s|%s|%s|%s|%d|%s", sessionID, tenantID, locale, chunk.Codec, chunk.Seq, chunk.SHA256))
	return crypto.VerifyHMACSHA256(s.signingKey, payload, chunk.HMACSignature)
}

func (s *Service) buildVoiceCommand(sessionID string, principal auth.Principal, locale, transcript string, vadEndpointMs int, idemKey string) (VoiceCommand, error) {
	if vadEndpointMs <= 0 {
		vadEndpointMs = defaultSilenceDuration
	}
	intent, region, conf := parseVoiceIntent(transcript)
	cmdID := newID("cmd")
	now := time.Now().UTC()

	sigPayload := []byte(fmt.Sprintf("%s|%s|%s|%s|%s|%s", cmdID, sessionID, principal.TenantID, locale, intent, crypto.SHA256Hex([]byte(transcript))))
	sig, err := crypto.SignHMACSHA256(s.signingKey, sigPayload)
	if err != nil {
		return VoiceCommand{}, err
	}

	checksum := crypto.SHA256Hex([]byte(fmt.Sprintf("%s|%s|%s|%s|%s|%s|%d", cmdID, sessionID, principal.TenantID, locale, intent, sig, 1)))
	return VoiceCommand{
		CommandID:        cmdID,
		SessionID:        sessionID,
		TenantID:         principal.TenantID,
		ActorID:          principal.ActorID,
		Locale:           locale,
		Transcript:       transcript,
		Intent:           intent,
		TargetRegion:     region,
		Confidence:       conf,
		VADEndpointMs:    vadEndpointMs,
		ChunkReceiptHMAC: sig,
		IdempotencyKey:   idemKey,
		AuditChecksum:    checksum,
		Status:           CmdStatusParsed,
		Version:          1,
		CreatedAt:        now,
		UpdatedAt:        now,
	}, nil
}

func parseVoiceIntent(transcript string) (intent, region string, confidence float64) {
	lower := strings.ToLower(strings.TrimSpace(transcript))
	switch {
	case strings.Contains(lower, "disconnect") || strings.Contains(lower, "turn off") || strings.Contains(lower, "stop vpn"):
		return "disconnect_vpn", "", 0.94
	case strings.Contains(lower, "switch") || strings.Contains(lower, "change region") || strings.Contains(lower, "move to"):
		for _, candidate := range []string{"us-east", "us-west", "eu-central", "ap-south", "ap-northeast", "singapore", "london", "tokyo", "frankfurt", "mumbai"} {
			if strings.Contains(lower, candidate) {
				return "switch_region", candidate, 0.92
			}
		}
		return "switch_region", "auto", 0.80
	case strings.Contains(lower, "connect") || strings.Contains(lower, "start vpn") || strings.Contains(lower, "turn on"):
		return "connect_vpn", "", 0.95
	case strings.Contains(lower, "status") || strings.Contains(lower, "latency"):
		return "check_status", "", 0.91
	case strings.Contains(lower, "mute") || strings.Contains(lower, "quiet"):
		return "mute_audio", "", 0.93
	case strings.Contains(lower, "repeat"):
		return "repeat_last", "", 0.90
	case strings.Contains(lower, "help"):
		return "help", "", 0.96
	default:
		return "unknown", "", 0.40
	}
}

func (s *Service) dispatchOWN09(parentCtx context.Context, sessionID, tenantID, locale, codec, inputText, receiptHMAC string) (string, string, bool) {
	if s.providerClient == nil || s.providerURL == "" {
		return StatusDegradedFallback, ProviderUnavailable, true
	}
	ctx, cancel := context.WithTimeout(parentCtx, s.providerTimeout)
	defer cancel()

	payload, err := json.Marshal(map[string]string{
		"session_id":          sessionID,
		"tenant_id":           tenantID,
		"locale":              locale,
		"codec":               codec,
		"input_text_sha256":   crypto.SHA256Hex([]byte(inputText)),
		"receipt_hmac_sha256": receiptHMAC,
		"contract_id":         ContractID,
		"event_type":          CloudEventType,
	})
	if err != nil {
		return StatusDegradedFallback, ProviderUnavailable, true
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.providerURL, bytes.NewReader(payload))
	if err != nil {
		return StatusDegradedFallback, ProviderUnavailable, true
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.providerClient.Do(ctx, tenantID, req)
	if err != nil {
		return StatusDegradedFallback, ProviderUnavailable, true
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return StatusDegradedFallback, ProviderUnavailable, true
	}
	return StatusSynthesized, ProviderDelivered, false
}

func (s *Service) allowRate(w http.ResponseWriter, tenantID string) bool {
	allowed, retryAfter := s.limiter.Allow(tenantID)
	if !allowed {
		secs := int(retryAfter.Seconds())
		if secs < 1 {
			secs = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		auth.WriteJSONError(w, http.StatusTooManyRequests, "rate_limited", "tenant rate limit exceeded")
		return false
	}
	return true
}

func (s *Service) tryReplay(w http.ResponseWriter, tenantID, scope, idemKey string, bodyBytes []byte) bool {
	rec, found, err := s.idem.Lookup(tenantID, scope, idemKey, bodyBytes)
	if err != nil {
		if errors.Is(err, idempotency.ErrConflict) {
			auth.WriteJSONError(w, http.StatusConflict, "idempotency_conflict", "idempotency key reused with different payload")
			return true
		}
		auth.WriteJSONError(w, http.StatusConflict, "idempotency_error", "idempotency lookup failed")
		return true
	}
	if !found {
		return false
	}
	w.Header().Set("X-Idempotent-Replay", "true")
	writeRawJSON(w, rec.StatusCode, rec.ResponseBody)
	return true
}

func loadCommandsTx(tx *bbolt.Tx, tenantID, sessionID string) []VoiceCommand {
	prefix := []byte(tenantID + "\x00" + sessionID + "\x00")
	var cmds []VoiceCommand
	c := tx.Bucket(bucketCommands).Cursor()
	for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
		var cmd VoiceCommand
		if err := json.Unmarshal(v, &cmd); err == nil && cmd.DeletedAt == nil {
			cmds = append(cmds, cmd)
		}
	}
	return cmds
}

func computeSessionChecksum(s AudioMediaSession) string {
	deleted := ""
	if s.DeletedAt != nil {
		deleted = s.DeletedAt.UTC().Format(time.RFC3339Nano)
	}
	raw := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%d|%s|%s|%d|%s",
		s.SessionID, s.TenantID, s.Status, s.Locale, s.Codec,
		s.ReceiptHMACSHA256, s.ChunkCount, s.ProviderStatus,
		deleted, s.Version, crypto.SHA256Hex([]byte(s.InputText)))
	return crypto.SHA256Hex([]byte(raw))
}

func parseItemPath(path string) (sessionID, subResource string) {
	var rest string
	switch {
	case strings.HasPrefix(path, CanonicalRoute+"/"):
		rest = strings.TrimPrefix(path, CanonicalRoute+"/")
	case strings.HasPrefix(path, AliasRoute+"/"):
		rest = strings.TrimPrefix(path, AliasRoute+"/")
	default:
		return "", ""
	}
	rest = strings.Trim(rest, "/")
	if rest == "" {
		return "", ""
	}
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) == 2 {
		return parts[0], parts[1]
	}
	return parts[0], ""
}

func sessionKey(tenantID, sessionID string) []byte {
	return []byte(tenantID + "\x00" + sessionID)
}

func commandKey(tenantID, sessionID, commandID string) []byte {
	return []byte(tenantID + "\x00" + sessionID + "\x00" + commandID)
}

func newID(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return prefix + "_" + hex.EncodeToString(b[:])
}

func readLimitedBody(r *http.Request) ([]byte, error) {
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

func writeJSON(w http.ResponseWriter, status int, payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		auth.WriteJSONError(w, http.StatusInternalServerError, "marshal_error", "failed to encode JSON response")
		return
	}
	writeRawJSON(w, status, raw)
}

func writeRawJSON(w http.ResponseWriter, status int, raw []byte) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}
