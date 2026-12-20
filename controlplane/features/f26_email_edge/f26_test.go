// Part of #2 (R28-F26), Refs #18.
package f26email

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"go.etcd.io/bbolt"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	vcrypto "github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
)

type testEnv struct {
	dbPath  string
	db      *bbolt.DB
	guard   *auth.Guard
	service *Service
	handler http.Handler
	secret  []byte
}

func newTestEnv(t *testing.T, relayURL string, limiter *ratelimit.Limiter) *testEnv {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "f26_test.db")
	secret := []byte("f26-test-master-secret-32-bytes!")
	return openTestEnv(t, dbPath, secret, relayURL, limiter)
}

func openTestEnv(t *testing.T, dbPath string, secret []byte, relayURL string, limiter *ratelimit.Limiter) *testEnv {
	t.Helper()
	db, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("open bbolt: %v", err)
	}
	guard, err := auth.NewGuard(db, secret)
	if err != nil {
		_ = db.Close()
		t.Fatalf("auth.NewGuard: %v", err)
	}
	svc, err := NewService(Config{
		DB:           db,
		Guard:        guard,
		MasterSecret: secret,
		RelayURL:     relayURL,
		Limiter:      limiter,
	})
	if err != nil {
		_ = db.Close()
		t.Fatalf("NewService: %v", err)
	}
	return &testEnv{
		dbPath:  dbPath,
		db:      db,
		guard:   guard,
		service: svc,
		handler: svc.Handler(),
		secret:  secret,
	}
}

func (e *testEnv) close() {
	if e.db != nil {
		_ = e.db.Close()
	}
}

func (e *testEnv) issueToken(t *testing.T, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := e.guard.IssueSessionToken(auth.Principal{
		TenantID: tenantID,
		ActorID:  actorID,
		Roles:    roles,
	}, time.Hour)
	if err != nil {
		t.Fatalf("IssueSessionToken: %v", err)
	}
	return tok
}

// Tier 1: Unit tests — Ed25519 DKIM sign/verify & HMAC-SHA256 inbound reply-token verification.
func TestUnit_DKIMAndReplyToken(t *testing.T) {
	env := newTestEnv(t, "", nil)
	defer env.close()

	bodyHash := vcrypto.SHA256Hex([]byte("hello branded edge"))
	payload := CanonicalDKIMPayload("mail.vipro.test", "alice@example.com", "Welcome", bodyHash, "2026-12-21T00:00:00Z")
	sig := env.service.SignDKIM(payload)

	if !VerifyDKIM(env.service.DKIMPublicKey(), payload, sig) {
		t.Fatalf("expected valid Ed25519 DKIM signature")
	}

	tampered := CanonicalDKIMPayload("mail.vipro.test", "evil@example.com", "Welcome", bodyHash, "2026-12-21T00:00:00Z")
	if VerifyDKIM(env.service.DKIMPublicKey(), tampered, sig) {
		t.Fatalf("expected tampered DKIM payload to fail verification")
	}

	replyTok, err := env.service.SignReplyToken("tenant-a", "msg-123")
	if err != nil {
		t.Fatalf("SignReplyToken: %v", err)
	}
	gotTenant, gotMsg, ok := env.service.VerifyReplyToken(replyTok)
	if !ok || gotTenant != "tenant-a" || gotMsg != "msg-123" {
		t.Fatalf("unexpected reply token verification: ok=%v tenant=%q msg=%q", ok, gotTenant, gotMsg)
	}
	if _, _, ok := env.service.VerifyReplyToken(replyTok + "0"); ok {
		t.Fatalf("expected tampered reply token to be rejected")
	}
}

// Tier 2: Integration tests — bbolt reopen, OWN-18 degraded fallback, optimistic lock 409, soft-delete non-resurrection.
func TestIntegration_ReopenFallbackLockingAndSoftDelete(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "f26_persist.db")
	secret := []byte("f26-persist-master-secret-32byte")

	env1 := openTestEnv(t, dbPath, secret, "", nil)
	tok := env1.issueToken(t, "tenant-alpha", "op-1", "operator")
	pub1 := env1.service.DKIMPublicKey()

	enqBody := `{"message_id":"msg_persist_1","sender_domain":"mail.vipro.test","recipient":"bob@example.com","subject":"Status","body":"ok","mta_sts_mode":"enforce"}`
	req := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/messages", bytes.NewBufferString(enqBody))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	env1.handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusCreated {
		env1.close()
		t.Fatalf("enqueue status=%d body=%s", rr.Code, rr.Body.String())
	}
	var created DeliveryRecord
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		env1.close()
		t.Fatalf("unmarshal created: %v", err)
	}
	if created.Status != StatusQueuedDegraded || created.ProviderStatus != ProviderUnavailable {
		env1.close()
		t.Fatalf("expected degraded OWN18 fallback, got status=%s provider=%s", created.Status, created.ProviderStatus)
	}
	if created.CloudEventType != CloudEventType {
		env1.close()
		t.Fatalf("unexpected cloud event type: %s", created.CloudEventType)
	}
	env1.close()

	// Reopen bbolt and verify persistence + key continuity.
	env2 := openTestEnv(t, dbPath, secret, "", nil)
	defer env2.close()
	if !bytes.Equal(pub1, env2.service.DKIMPublicKey()) {
		t.Fatalf("DKIM public key changed across bbolt reopen")
	}

	tok2 := env2.issueToken(t, "tenant-alpha", "op-1", "operator")
	listReq := httptest.NewRequest(http.MethodGet, AliasRoute+"/messages", nil)
	listReq.Header.Set("Authorization", "Bearer "+tok2)
	listRR := httptest.NewRecorder()
	env2.handler.ServeHTTP(listRR, listReq)
	if listRR.Code != http.StatusOK {
		t.Fatalf("list after reopen status=%d", listRR.Code)
	}
	var listed struct {
		Items []DeliveryRecord `json:"items"`
	}
	if err := json.Unmarshal(listRR.Body.Bytes(), &listed); err != nil {
		t.Fatalf("unmarshal list: %v", err)
	}
	if len(listed.Items) != 1 || listed.Items[0].MessageID != "msg_persist_1" {
		t.Fatalf("expected persisted message after reopen, got %+v", listed.Items)
	}

	// Optimistic lock mismatch -> 409.
	delBad := httptest.NewRequest(http.MethodDelete, CanonicalRoute+"/messages/msg_persist_1?version=99", nil)
	delBad.Header.Set("Authorization", "Bearer "+tok2)
	delBadRR := httptest.NewRecorder()
	env2.handler.ServeHTTP(delBadRR, delBad)
	if delBadRR.Code != http.StatusConflict {
		t.Fatalf("expected 409 on version conflict, got %d", delBadRR.Code)
	}

	// Valid soft delete -> 200.
	delOK := httptest.NewRequest(http.MethodDelete, CanonicalRoute+"/messages/msg_persist_1?version=1", nil)
	delOK.Header.Set("Authorization", "Bearer "+tok2)
	delOKRR := httptest.NewRecorder()
	env2.handler.ServeHTTP(delOKRR, delOK)
	if delOKRR.Code != http.StatusOK {
		t.Fatalf("expected 200 on delete, got %d body=%s", delOKRR.Code, delOKRR.Body.String())
	}

	// Soft-delete non-resurrection on duplicate DELETE and re-POST with same ID -> 409.
	delAgain := httptest.NewRequest(http.MethodDelete, CanonicalRoute+"/messages/msg_persist_1?version=2", nil)
	delAgain.Header.Set("Authorization", "Bearer "+tok2)
	delAgainRR := httptest.NewRecorder()
	env2.handler.ServeHTTP(delAgainRR, delAgain)
	if delAgainRR.Code != http.StatusConflict {
		t.Fatalf("expected 409 on deleting soft-deleted message, got %d", delAgainRR.Code)
	}

	resurrect := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/messages", bytes.NewBufferString(enqBody))
	resurrect.Header.Set("Authorization", "Bearer "+tok2)
	resurrect.Header.Set("Content-Type", "application/json")
	resurrectRR := httptest.NewRecorder()
	env2.handler.ServeHTTP(resurrectRR, resurrect)
	if resurrectRR.Code != http.StatusConflict {
		t.Fatalf("expected 409 on resurrecting soft-deleted message, got %d", resurrectRR.Code)
	}
}

// Tier 3: HTTP contract tests — 401/401-spoof/400/409-idem/429/201/200, tenant isolation, <120ms enqueue SLA.
func TestHTTPContract_SecurityIdempotencyRateLimitAndSLA(t *testing.T) {
	env := newTestEnv(t, "", ratelimit.NewLimiter(10, 10))
	defer env.close()

	// 401 missing auth.
	unauthReq := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/messages", nil)
	unauthRR := httptest.NewRecorder()
	env.handler.ServeHTTP(unauthRR, unauthReq)
	if unauthRR.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on missing auth, got %d", unauthRR.Code)
	}

	tokA := env.issueToken(t, "tenant-a", "actor-a", "operator")
	tokB := env.issueToken(t, "tenant-b", "actor-b", "operator")

	// 401 spoofed x-tenant-id / x-actor-* headers.
	spoofReq := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/messages", nil)
	spoofReq.Header.Set("Authorization", "Bearer "+tokA)
	spoofReq.Header.Set("x-tenant-id", "tenant-b")
	spoofReq.Header.Set("x-actor-id", "attacker")
	spoofRR := httptest.NewRecorder()
	env.handler.ServeHTTP(spoofRR, spoofReq)
	if spoofRR.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed identity headers, got %d", spoofRR.Code)
	}

	// 400 invalid mta_sts_mode.
	badReq := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/messages", bytes.NewBufferString(`{"sender_domain":"mail.vipro.test","recipient":"a@b.com","subject":"s","body":"b","mta_sts_mode":"none"}`))
	badReq.Header.Set("Authorization", "Bearer "+tokA)
	badReq.Header.Set("Content-Type", "application/json")
	badRR := httptest.NewRecorder()
	env.handler.ServeHTTP(badRR, badReq)
	if badRR.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid mta_sts_mode, got %d", badRR.Code)
	}

	// 201 enqueue within <120ms SLA + Cache-Control: no-store.
	body1 := `{"sender_domain":"mail.vipro.test","recipient":"user@example.com","subject":"SLA Test","body":"payload","mta_sts_mode":"testing"}`
	start := time.Now()
	enqReq := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/messages", bytes.NewBufferString(body1))
	enqReq.Header.Set("Authorization", "Bearer "+tokA)
	enqReq.Header.Set("Content-Type", "application/json")
	enqReq.Header.Set("Idempotency-Key", "idem-1")
	enqRR := httptest.NewRecorder()
	env.handler.ServeHTTP(enqRR, enqReq)
	elapsed := time.Since(start)

	if enqRR.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d body=%s", enqRR.Code, enqRR.Body.String())
	}
	if enqRR.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", enqRR.Header().Get("Cache-Control"))
	}
	if elapsed >= 120*time.Millisecond {
		t.Fatalf("enqueue exceeded 120ms SLA: %v", elapsed)
	}

	var recA DeliveryRecord
	if err := json.Unmarshal(enqRR.Body.Bytes(), &recA); err != nil {
		t.Fatalf("unmarshal recA: %v", err)
	}

	// 409 idempotency key conflict with different body.
	conflictReq := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/messages", bytes.NewBufferString(`{"sender_domain":"mail.vipro.test","recipient":"other@example.com","subject":"Different","body":"x","mta_sts_mode":"testing"}`))
	conflictReq.Header.Set("Authorization", "Bearer "+tokA)
	conflictReq.Header.Set("Content-Type", "application/json")
	conflictReq.Header.Set("Idempotency-Key", "idem-1")
	conflictRR := httptest.NewRecorder()
	env.handler.ServeHTTP(conflictRR, conflictReq)
	if conflictRR.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", conflictRR.Code)
	}

	// Inbound reply-pipe: tenant-b cannot use tenant-a's reply token.
	crossInb := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/inbound", bytes.NewBufferString(`{"reply_token":"`+recA.ReplyToken+`","from":"user@example.com","subject":"Re: SLA Test","body":"reply"}`))
	crossInb.Header.Set("Authorization", "Bearer "+tokB)
	crossInb.Header.Set("Content-Type", "application/json")
	crossInbRR := httptest.NewRecorder()
	env.handler.ServeHTTP(crossInbRR, crossInb)
	if crossInbRR.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on cross-tenant reply token, got %d", crossInbRR.Code)
	}

	// Inbound reply-pipe: tenant-a succeeds (201).
	okInb := httptest.NewRequest(http.MethodPost, CanonicalRoute+"/inbound", bytes.NewBufferString(`{"reply_token":"`+recA.ReplyToken+`","from":"user@example.com","subject":"Re: SLA Test","body":"reply"}`))
	okInb.Header.Set("Authorization", "Bearer "+tokA)
	okInb.Header.Set("Content-Type", "application/json")
	okInbRR := httptest.NewRecorder()
	env.handler.ServeHTTP(okInbRR, okInb)
	if okInbRR.Code != http.StatusCreated {
		t.Fatalf("expected 201 on valid inbound reply, got %d body=%s", okInbRR.Code, okInbRR.Body.String())
	}

	// Tenant isolation: tenant-b list returns 0 items.
	listB := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/messages", nil)
	listB.Header.Set("Authorization", "Bearer "+tokB)
	listBRR := httptest.NewRecorder()
	env.handler.ServeHTTP(listBRR, listB)
	if listBRR.Code != http.StatusOK {
		t.Fatalf("expected 200 on tenant-b list, got %d", listBRR.Code)
	}
	var resB struct {
		Items []DeliveryRecord `json:"items"`
	}
	if err := json.Unmarshal(listBRR.Body.Bytes(), &resB); err != nil {
		t.Fatalf("unmarshal tenant-b list: %v", err)
	}
	if len(resB.Items) != 0 {
		t.Fatalf("expected 0 items for tenant-b, got %d", len(resB.Items))
	}

	// 429 rate limiting on tight limiter.
	rlEnv := newTestEnv(t, "", ratelimit.NewLimiter(1, 1))
	defer rlEnv.close()
	rlTok := rlEnv.issueToken(t, "tenant-rl", "actor-rl", "operator")
	r1 := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/messages", nil)
	r1.Header.Set("Authorization", "Bearer "+rlTok)
	rr1 := httptest.NewRecorder()
	rlEnv.handler.ServeHTTP(rr1, r1)
	if rr1.Code != http.StatusOK {
		t.Fatalf("expected 200 on first rate-limited call, got %d", rr1.Code)
	}
	r2 := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/messages", nil)
	r2.Header.Set("Authorization", "Bearer "+rlTok)
	rr2 := httptest.NewRecorder()
	rlEnv.handler.ServeHTTP(rr2, r2)
	if rr2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 when rate limited, got %d", rr2.Code)
	}
}
