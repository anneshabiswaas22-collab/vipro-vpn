// Package f26email implements R28-F26: R25 Branded Email Edge & Inbound Reply Pipe.
// Part of #2 (R28-F26), Refs #18.
package f26email

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"go.etcd.io/bbolt"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	vcrypto "github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/idempotency"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/resilienthttp"
)

const (
	// CanonicalRoute is the primary R28-F26 route prefix.
	CanonicalRoute = "/api/v2/vipro_vpn/r25-branded-email-edge-inbound-reply-pipe"
	// AliasRoute is the short alias route prefix for the email edge.
	AliasRoute = "/api/v2/vipro_vpn/email-edge"
	// CloudEventType identifies R28-F26 CloudEvents payloads.
	CloudEventType = "com.aether.r28.r25_branded_email_edge_inbound_reply_pipe.v1"
	// ProviderUnavailable is emitted when the OWN-18 relay cannot deliver synchronously.
	ProviderUnavailable = "OWN18_PROVIDER_UNAVAILABLE"

	// Direction values.
	DirectionOutbound = "OUTBOUND"
	DirectionInbound  = "INBOUND"

	// MTA-STS policy modes.
	MTASTSModeEnforce = "enforce"
	MTASTSModeTesting = "testing"

	// Delivery statuses.
	StatusSent           = "SENT"
	StatusQueuedDegraded = "QUEUED_DEGRADED"
	StatusReceived       = "RECEIVED"
	StatusDeleted        = "DELETED"

	defaultDKIMSelector = "r25edge"
	defaultRelayTimeout = 50 * time.Millisecond
	maxBodyBytes        = 1 << 20 // 1 MiB
	idemScope           = "f26:email"
	replyKeyPurpose     = "f26:inbound-reply-token"
)

var (
	bucketMessages   = []byte("f26_comms_messages")
	bucketReplyIndex = []byte("f26_comms_reply_index")
	bucketKeys       = []byte("f26_comms_keys")
	keyDKIMPublic    = []byte("dkim_ed25519_pub")
	keyDKIMPrivate   = []byte("dkim_ed25519_priv")

	// ErrNotFound indicates a requested message does not exist for the tenant.
	ErrNotFound = errors.New("message not found")
	// ErrVersionConflict indicates an optimistic lock version mismatch.
	ErrVersionConflict = errors.New("version conflict")
	// ErrDeleted indicates a soft-deleted record cannot be modified or resurrected.
	ErrDeleted = errors.New("message is deleted")
)

// Config configures a Service instance.
type Config struct {
	DB           *bbolt.DB
	Guard        *auth.Guard
	MasterSecret []byte
	RelayURL     string
	RelayClient  *resilienthttp.Client
	RelayTimeout time.Duration
	Limiter      *ratelimit.Limiter
	DKIMSelector string
}

// DeliveryRecord mirrors vipro_vpn_comms_delivery_log_f26 for durable bbolt persistence.
type DeliveryRecord struct {
	MessageID      string     `json:"message_id"`
	TenantID       string     `json:"tenant_id"`
	SenderDomain   string     `json:"sender_domain"`
	Recipient      string     `json:"recipient"`
	Subject        string     `json:"subject"`
	BodySHA256     string     `json:"body_sha256"`
	DKIMSignature  string     `json:"dkim_signature"`
	DKIMSelector   string     `json:"dkim_selector,omitempty"`
	MTASTSMode     string     `json:"mta_sts_mode"`
	ReplyToken     string     `json:"reply_token"`
	Direction      string     `json:"direction"`
	Status         string     `json:"status"`
	ProviderStatus string     `json:"provider_status"`
	CloudEventType string     `json:"cloud_event_type"`
	Version        int64      `json:"version"`
	DeletedAt      *time.Time `json:"deleted_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// EnqueueRequest is the payload accepted by POST /messages.
type EnqueueRequest struct {
	MessageID    string `json:"message_id,omitempty"`
	SenderDomain string `json:"sender_domain"`
	Recipient    string `json:"recipient"`
	Subject      string `json:"subject"`
	Body         string `json:"body"`
	MTASTSMode   string `json:"mta_sts_mode,omitempty"`
}

// InboundReplyRequest is the payload accepted by POST /inbound.
type InboundReplyRequest struct {
	MessageID  string `json:"message_id,omitempty"`
	ReplyToken string `json:"reply_token"`
	From       string `json:"from"`
	Subject    string `json:"subject"`
	Body       string `json:"body"`
	MTASTSMode string `json:"mta_sts_mode,omitempty"`
}

// DeleteRequest optionally carries the expected version for optimistic locking.
type DeleteRequest struct {
	Version int64 `json:"version"`
}

type replyIndexEntry struct {
	TenantID  string `json:"tenant_id"`
	MessageID string `json:"message_id"`
}

type errorResponse struct {
	Error string `json:"error"`
	Code  string `json:"code,omitempty"`
}

// Service implements the R28-F26 HTTP API backed by ACID bbolt storage.
type Service struct {
	db           *bbolt.DB
	guard        *auth.Guard
	idem         *idempotency.Store
	limiter      *ratelimit.Limiter
	replyKey     []byte
	dkimPub      ed25519.PublicKey
	dkimPriv     ed25519.PrivateKey
	dkimSelector string
	relayURL     string
	relayClient  *resilienthttp.Client
	relayTimeout time.Duration
}

// NewService initializes durable bbolt buckets, loads or generates Ed25519 DKIM keys,
// and derives the HMAC-SHA256 inbound reply-token signing key.
func NewService(cfg Config) (*Service, error) {
	if cfg.DB == nil {
		return nil, errors.New("bbolt db is required")
	}
	if cfg.Guard == nil {
		return nil, errors.New("auth guard is required")
	}
	if len(cfg.MasterSecret) == 0 {
		return nil, errors.New("master secret is required")
	}

	idemStore, err := idempotency.NewStore(cfg.DB)
	if err != nil {
		return nil, fmt.Errorf("init idempotency store: %w", err)
	}

	replyKey, err := vcrypto.DerivePurposeKey(cfg.MasterSecret, replyKeyPurpose)
	if err != nil {
		return nil, fmt.Errorf("derive reply token key: %w", err)
	}

	var pub ed25519.PublicKey
	var priv ed25519.PrivateKey
	if err := cfg.DB.Update(func(tx *bbolt.Tx) error {
		if _, err := tx.CreateBucketIfNotExists(bucketMessages); err != nil {
			return err
		}
		if _, err := tx.CreateBucketIfNotExists(bucketReplyIndex); err != nil {
			return err
		}
		kb, err := tx.CreateBucketIfNotExists(bucketKeys)
		if err != nil {
			return err
		}
		existingPub := kb.Get(keyDKIMPublic)
		existingPriv := kb.Get(keyDKIMPrivate)
		if len(existingPub) == ed25519.PublicKeySize && len(existingPriv) == ed25519.PrivateKeySize {
			pub = append(ed25519.PublicKey(nil), existingPub...)
			priv = append(ed25519.PrivateKey(nil), existingPriv...)
			return nil
		}
		genPub, genPriv, err := vcrypto.GenerateEd25519KeyPair()
		if err != nil {
			return err
		}
		if err := kb.Put(keyDKIMPublic, genPub); err != nil {
			return err
		}
		if err := kb.Put(keyDKIMPrivate, genPriv); err != nil {
			return err
		}
		pub = genPub
		priv = genPriv
		return nil
	}); err != nil {
		return nil, fmt.Errorf("init bbolt buckets/keys: %w", err)
	}

	selector := cfg.DKIMSelector
	if selector == "" {
		selector = defaultDKIMSelector
	}
	timeout := cfg.RelayTimeout
	if timeout <= 0 {
		timeout = defaultRelayTimeout
	}
	limiter := cfg.Limiter
	if limiter == nil {
		limiter = ratelimit.NewLimiter(60, 60)
	}

	return &Service{
		db:           cfg.DB,
		guard:        cfg.Guard,
		idem:         idemStore,
		limiter:      limiter,
		replyKey:     replyKey,
		dkimPub:      pub,
		dkimPriv:     priv,
		dkimSelector: selector,
		relayURL:     cfg.RelayURL,
		relayClient:  cfg.RelayClient,
		relayTimeout: timeout,
	}, nil
}

// DKIMPublicKey returns a copy of the service's Ed25519 DKIM public key.
func (s *Service) DKIMPublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), s.dkimPub...)
}

// CanonicalDKIMPayload builds the deterministic bytes signed for DKIM header/body integrity.
func CanonicalDKIMPayload(senderDomain, recipient, subject, bodySHA256, timestamp string) []byte {
	canonical := strings.Join([]string{
		"v=1",
		"d=" + strings.ToLower(strings.TrimSpace(senderDomain)),
		"to=" + strings.ToLower(strings.TrimSpace(recipient)),
		"s=" + strings.TrimSpace(subject),
		"bh=" + strings.ToLower(strings.TrimSpace(bodySHA256)),
		"t=" + strings.TrimSpace(timestamp),
	}, ";")
	return []byte(canonical)
}

// SignDKIM signs a canonical DKIM payload with the service's Ed25519 private key.
func (s *Service) SignDKIM(payload []byte) string {
	return vcrypto.SignEd25519(s.dkimPriv, payload)
}

// VerifyDKIM verifies a base64 Ed25519 DKIM signature against the given public key.
func VerifyDKIM(pub ed25519.PublicKey, payload []byte, sigB64 string) bool {
	if len(pub) != ed25519.PublicKeySize || sigB64 == "" {
		return false
	}
	return vcrypto.VerifyEd25519(pub, payload, sigB64)
}

// SignReplyToken creates an HMAC-SHA256 authenticated inbound reply-pipe token.
func (s *Service) SignReplyToken(tenantID, messageID string) (string, error) {
	if tenantID == "" || messageID == "" {
		return "", errors.New("tenant_id and message_id are required")
	}
	msg := []byte(tenantID + "." + messageID)
	sigHex, err := vcrypto.SignHMACSHA256(s.replyKey, msg)
	if err != nil {
		return "", err
	}
	return tenantID + "." + messageID + "." + sigHex, nil
}

// VerifyReplyToken validates an inbound reply-pipe token and extracts tenantID and messageID.
func (s *Service) VerifyReplyToken(token string) (string, string, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", "", false
	}
	tenantID, messageID, sigHex := parts[0], parts[1], parts[2]
	if tenantID == "" || messageID == "" || sigHex == "" {
		return "", "", false
	}
	msg := []byte(tenantID + "." + messageID)
	if !vcrypto.VerifyHMACSHA256(s.replyKey, msg, sigHex) {
		return "", "", false
	}
	return tenantID, messageID, true
}

// Handler returns an http.Handler serving both CanonicalRoute and AliasRoute behind auth.Guard.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	for _, prefix := range []string{CanonicalRoute, AliasRoute} {
		mux.Handle(prefix+"/messages", s.guard.Middleware(
			[]string{"viewer", "operator", "admin"},
			http.HandlerFunc(s.handleMessages),
		))
		mux.Handle(prefix+"/messages/", s.guard.Middleware(
			[]string{"viewer", "operator", "admin"},
			http.HandlerFunc(s.handleMessageByID),
		))
		mux.Handle(prefix+"/inbound", s.guard.Middleware(
			[]string{"viewer", "operator", "admin"},
			http.HandlerFunc(s.handleInbound),
		))
	}
	return mux
}

func (s *Service) handleMessages(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok || principal.TenantID == "" {
		writeJSON(w, http.StatusUnauthorized, errorResponse{Error: "unauthorized"})
		return
	}
	if !s.allowRate(w, principal.TenantID) {
		return
	}

	switch r.Method {
	case http.MethodGet:
		s.listMessages(w, principal.TenantID)
	case http.MethodPost:
		if !hasAnyRole(principal.Roles, "operator", "admin") {
			writeJSON(w, http.StatusForbidden, errorResponse{Error: "forbidden"})
			return
		}
		s.enqueueMessage(w, r, principal.TenantID)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, errorResponse{Error: "method not allowed"})
	}
}

func (s *Service) handleMessageByID(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok || principal.TenantID == "" {
		writeJSON(w, http.StatusUnauthorized, errorResponse{Error: "unauthorized"})
		return
	}
	if !s.allowRate(w, principal.TenantID) {
		return
	}

	messageID := extractMessageID(r.URL.Path)
	if messageID == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse{Error: "message_id is required"})
		return
	}

	switch r.Method {
	case http.MethodDelete:
		if !hasAnyRole(principal.Roles, "operator", "admin") {
			writeJSON(w, http.StatusForbidden, errorResponse{Error: "forbidden"})
			return
		}
		s.deleteMessage(w, r, principal.TenantID, messageID)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, errorResponse{Error: "method not allowed"})
	}
}

func (s *Service) handleInbound(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok || principal.TenantID == "" {
		writeJSON(w, http.StatusUnauthorized, errorResponse{Error: "unauthorized"})
		return
	}
	if !s.allowRate(w, principal.TenantID) {
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, errorResponse{Error: "method not allowed"})
		return
	}
	if !hasAnyRole(principal.Roles, "operator", "admin") {
		writeJSON(w, http.StatusForbidden, errorResponse{Error: "forbidden"})
		return
	}

	bodyBytes, err := readLimitedBody(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{Error: err.Error()})
		return
	}

	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idemKey != "" {
		if replayed := s.tryReplay(w, principal.TenantID, idemKey, bodyBytes); replayed {
			return
		}
	}

	var req InboundReplyRequest
	if err := json.Unmarshal(bodyBytes, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{Error: "invalid json payload"})
		return
	}

	mode, err := normalizeMTASTS(req.MTASTSMode)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{Error: err.Error()})
		return
	}
	if strings.TrimSpace(req.ReplyToken) == "" || strings.TrimSpace(req.From) == "" || strings.TrimSpace(req.Subject) == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse{Error: "reply_token, from, and subject are required"})
		return
	}

	tokenTenant, parentMessageID, valid := s.VerifyReplyToken(req.ReplyToken)
	if !valid || tokenTenant != principal.TenantID {
		writeJSON(w, http.StatusUnauthorized, errorResponse{Error: "invalid reply token"})
		return
	}

	msgID := strings.TrimSpace(req.MessageID)
	if msgID == "" {
		msgID, err = generateID("inb")
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, errorResponse{Error: "failed to generate message id"})
			return
		}
	}

	now := time.Now().UTC()
	bodyHash := vcrypto.SHA256Hex([]byte(req.Body))
	senderDomain := extractDomain(req.From)
	dkimPayload := CanonicalDKIMPayload(senderDomain, parentMessageID, req.Subject, bodyHash, now.Format(time.RFC3339Nano))
	dkimSig := s.SignDKIM(dkimPayload)

	rec := DeliveryRecord{
		MessageID:      msgID,
		TenantID:       principal.TenantID,
		SenderDomain:   senderDomain,
		Recipient:      parentMessageID,
		Subject:        strings.TrimSpace(req.Subject),
		BodySHA256:     bodyHash,
		DKIMSignature:  dkimSig,
		DKIMSelector:   s.dkimSelector,
		MTASTSMode:     mode,
		ReplyToken:     req.ReplyToken,
		Direction:      DirectionInbound,
		Status:         StatusReceived,
		ProviderStatus: "INBOUND_VERIFIED",
		CloudEventType: CloudEventType,
		Version:        1,
		CreatedAt:      now,
		UpdatedAt:      now,
	}

	if err := s.putNewRecord(rec); err != nil {
		if errors.Is(err, ErrDeleted) || errors.Is(err, ErrVersionConflict) {
			writeJSON(w, http.StatusConflict, errorResponse{Error: err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, errorResponse{Error: "persistence failed"})
		return
	}

	respBytes, _ := json.Marshal(rec)
	if idemKey != "" {
		_ = s.idem.Save(principal.TenantID, idemScope, idemKey, bodyBytes, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) listMessages(w http.ResponseWriter, tenantID string) {
	prefix := []byte(tenantID + "\x00")
	records := make([]DeliveryRecord, 0)
	if err := s.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketMessages)
		if b == nil {
			return nil
		}
		c := b.Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var rec DeliveryRecord
			if err := json.Unmarshal(v, &rec); err != nil {
				return err
			}
			if rec.DeletedAt != nil {
				continue
			}
			records = append(records, rec)
		}
		return nil
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, errorResponse{Error: "failed to list messages"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":            records,
		"cloud_event_type": CloudEventType,
	})
}

func (s *Service) enqueueMessage(w http.ResponseWriter, r *http.Request, tenantID string) {
	bodyBytes, err := readLimitedBody(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{Error: err.Error()})
		return
	}

	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idemKey != "" {
		if replayed := s.tryReplay(w, tenantID, idemKey, bodyBytes); replayed {
			return
		}
	}

	var req EnqueueRequest
	if err := json.Unmarshal(bodyBytes, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{Error: "invalid json payload"})
		return
	}

	mode, err := normalizeMTASTS(req.MTASTSMode)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{Error: err.Error()})
		return
	}
	senderDomain := strings.TrimSpace(req.SenderDomain)
	recipient := strings.TrimSpace(req.Recipient)
	subject := strings.TrimSpace(req.Subject)
	if senderDomain == "" || recipient == "" || !strings.Contains(recipient, "@") || subject == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse{Error: "sender_domain, valid recipient, and subject are required"})
		return
	}

	msgID := strings.TrimSpace(req.MessageID)
	if msgID == "" {
		msgID, err = generateID("msg")
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, errorResponse{Error: "failed to generate message id"})
			return
		}
	}

	replyToken, err := s.SignReplyToken(tenantID, msgID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errorResponse{Error: "failed to sign reply token"})
		return
	}

	now := time.Now().UTC()
	bodyHash := vcrypto.SHA256Hex([]byte(req.Body))
	dkimPayload := CanonicalDKIMPayload(senderDomain, recipient, subject, bodyHash, now.Format(time.RFC3339Nano))
	dkimSig := s.SignDKIM(dkimPayload)

	status, providerStatus := s.dispatchOWN18(r.Context(), msgID, tenantID, senderDomain, recipient, subject, bodyHash, dkimSig, mode, replyToken)

	rec := DeliveryRecord{
		MessageID:      msgID,
		TenantID:       tenantID,
		SenderDomain:   senderDomain,
		Recipient:      recipient,
		Subject:        subject,
		BodySHA256:     bodyHash,
		DKIMSignature:  dkimSig,
		DKIMSelector:   s.dkimSelector,
		MTASTSMode:     mode,
		ReplyToken:     replyToken,
		Direction:      DirectionOutbound,
		Status:         status,
		ProviderStatus: providerStatus,
		CloudEventType: CloudEventType,
		Version:        1,
		CreatedAt:      now,
		UpdatedAt:      now,
	}

	if err := s.putNewRecord(rec); err != nil {
		if errors.Is(err, ErrDeleted) || errors.Is(err, ErrVersionConflict) {
			writeJSON(w, http.StatusConflict, errorResponse{Error: err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, errorResponse{Error: "persistence failed"})
		return
	}

	respBytes, _ := json.Marshal(rec)
	if idemKey != "" {
		_ = s.idem.Save(tenantID, idemScope, idemKey, bodyBytes, http.StatusCreated, respBytes, idempotency.DefaultTTL)
	}
	writeRawJSON(w, http.StatusCreated, respBytes)
}

func (s *Service) deleteMessage(w http.ResponseWriter, r *http.Request, tenantID, messageID string) {
	expectedVersion := parseExpectedVersion(r)
	var deleted DeliveryRecord

	err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketMessages)
		key := messageKey(tenantID, messageID)
		raw := b.Get(key)
		if raw == nil {
			return ErrNotFound
		}
		var rec DeliveryRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return err
		}
		if rec.DeletedAt != nil {
			return ErrDeleted
		}
		if expectedVersion > 0 && rec.Version != expectedVersion {
			return ErrVersionConflict
		}
		now := time.Now().UTC()
		rec.DeletedAt = &now
		rec.Status = StatusDeleted
		rec.Version++
		rec.UpdatedAt = now
		encoded, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		if err := b.Put(key, encoded); err != nil {
			return err
		}
		deleted = rec
		return nil
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrNotFound):
			writeJSON(w, http.StatusNotFound, errorResponse{Error: err.Error()})
		case errors.Is(err, ErrVersionConflict), errors.Is(err, ErrDeleted):
			writeJSON(w, http.StatusConflict, errorResponse{Error: err.Error()})
		default:
			writeJSON(w, http.StatusInternalServerError, errorResponse{Error: "delete failed"})
		}
		return
	}
	writeJSON(w, http.StatusOK, deleted)
}

func (s *Service) putNewRecord(rec DeliveryRecord) error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketMessages)
		key := messageKey(rec.TenantID, rec.MessageID)
		if existingRaw := b.Get(key); existingRaw != nil {
			var existing DeliveryRecord
			if err := json.Unmarshal(existingRaw, &existing); err != nil {
				return err
			}
			if existing.DeletedAt != nil {
				return ErrDeleted
			}
			return ErrVersionConflict
		}
		encoded, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		if err := b.Put(key, encoded); err != nil {
			return err
		}
		if rec.Direction == DirectionOutbound && rec.ReplyToken != "" {
			idx := tx.Bucket(bucketReplyIndex)
			idxVal, err := json.Marshal(replyIndexEntry{TenantID: rec.TenantID, MessageID: rec.MessageID})
			if err != nil {
				return err
			}
			if err := idx.Put([]byte(rec.ReplyToken), idxVal); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Service) dispatchOWN18(
	parentCtx context.Context,
	msgID, tenantID, senderDomain, recipient, subject, bodyHash, dkimSig, mode, replyToken string,
) (string, string) {
	if s.relayClient == nil || strings.TrimSpace(s.relayURL) == "" {
		return StatusQueuedDegraded, ProviderUnavailable
	}
	ctx, cancel := context.WithTimeout(parentCtx, s.relayTimeout)
	defer cancel()

	payload, err := json.Marshal(map[string]string{
		"message_id":     msgID,
		"tenant_id":      tenantID,
		"sender_domain":  senderDomain,
		"recipient":      recipient,
		"subject":        subject,
		"body_sha256":    bodyHash,
		"dkim_signature": dkimSig,
		"mta_sts_mode":   mode,
		"reply_token":    replyToken,
		"event_type":     CloudEventType,
	})
	if err != nil {
		return StatusQueuedDegraded, ProviderUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.relayURL, bytes.NewReader(payload))
	if err != nil {
		return StatusQueuedDegraded, ProviderUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.relayClient.Do(ctx, tenantID, req)
	if err != nil {
		return StatusQueuedDegraded, ProviderUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return StatusQueuedDegraded, ProviderUnavailable
	}
	return StatusSent, "OWN18_DELIVERED"
}

func (s *Service) allowRate(w http.ResponseWriter, tenantID string) bool {
	allowed, retryAfter := s.limiter.Allow(tenantID)
	if !allowed {
		secs := int(retryAfter.Seconds())
		if secs < 1 {
			secs = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeJSON(w, http.StatusTooManyRequests, errorResponse{Error: "rate limit exceeded"})
		return false
	}
	return true
}

func (s *Service) tryReplay(w http.ResponseWriter, tenantID, idemKey string, bodyBytes []byte) bool {
	rec, found, err := s.idem.Lookup(tenantID, idemScope, idemKey, bodyBytes)
	if err != nil {
		writeJSON(w, http.StatusConflict, errorResponse{Error: "idempotency key conflict"})
		return true
	}
	if !found {
		return false
	}
	w.Header().Set("X-Idempotent-Replay", "true")
	writeRawJSON(w, rec.StatusCode, rec.ResponseBody)
	return true
}

func messageKey(tenantID, messageID string) []byte {
	return []byte(tenantID + "\x00" + messageID)
}

func normalizeMTASTS(mode string) (string, error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" {
		return MTASTSModeEnforce, nil
	}
	if m != MTASTSModeEnforce && m != MTASTSModeTesting {
		return "", errors.New("mta_sts_mode must be enforce or testing")
	}
	return m, nil
}

func extractMessageID(path string) string {
	for _, marker := range []string{CanonicalRoute + "/messages/", AliasRoute + "/messages/"} {
		if strings.HasPrefix(path, marker) {
			id := strings.TrimPrefix(path, marker)
			id = strings.Trim(id, "/")
			if strings.Contains(id, "/") {
				return ""
			}
			return id
		}
	}
	return ""
}

func extractDomain(addr string) string {
	if i := strings.LastIndex(addr, "@"); i >= 0 && i+1 < len(addr) {
		return strings.ToLower(strings.TrimSpace(addr[i+1:]))
	}
	return "unknown.invalid"
}

func parseExpectedVersion(r *http.Request) int64 {
	if v := strings.TrimSpace(r.URL.Query().Get("version")); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			return n
		}
	}
	if etag := strings.Trim(strings.TrimSpace(r.Header.Get("If-Match")), `"`); etag != "" {
		if n, err := strconv.ParseInt(etag, 10, 64); err == nil && n > 0 {
			return n
		}
	}
	if r.Body != nil {
		raw, err := readLimitedBody(r)
		if err == nil && len(bytes.TrimSpace(raw)) > 0 {
			var dr DeleteRequest
			if err := json.Unmarshal(raw, &dr); err == nil && dr.Version > 0 {
				return dr.Version
			}
		}
	}
	return 0
}

func hasAnyRole(roles []string, wanted ...string) bool {
	for _, r := range roles {
		for _, w := range wanted {
			if r == w {
				return true
			}
		}
	}
	return false
}

func readLimitedBody(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	defer r.Body.Close()
	data, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		return nil, errors.New("failed to read request body")
	}
	if len(data) > maxBodyBytes {
		return nil, errors.New("request body too large")
	}
	return data, nil
}

func generateID(prefix string) (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return prefix + "_" + hex.EncodeToString(buf), nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	data, _ := json.Marshal(payload)
	writeRawJSON(w, status, data)
}

func writeRawJSON(w http.ResponseWriter, status int, data []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}
