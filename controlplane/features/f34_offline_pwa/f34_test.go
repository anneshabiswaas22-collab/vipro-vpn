package f34_offline_pwa

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	"go.etcd.io/bbolt"
)

const (
	testJWTSecret = "0123456789abcdef0123456789abcdef"
	testMasterKey = "fedcba9876543210fedcba9876543210"
)

type testEnv struct {
	dbPath string
	db     *bbolt.DB
	guard  *auth.Guard
	svc    *Service
	mux    *http.ServeMux
}

func newTestEnv(t *testing.T, rate float64, burst int) *testEnv {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "f34_test.db")
	db, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("open bbolt: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	guard, err := auth.NewGuard(db, []byte(testJWTSecret))
	if err != nil {
		t.Fatalf("new auth guard: %v", err)
	}

	svc, err := NewService(Config{
		DB:                   db,
		Guard:                guard,
		MasterKey:            []byte(testMasterKey),
		RateLimitPerSec:      rate,
		RateLimitBurst:       burst,
		AllowLoopbackForTest: true,
	})
	if err != nil {
		t.Fatalf("new f34 service: %v", err)
	}

	mux := http.NewServeMux()
	svc.RegisterRoutes(mux)

	return &testEnv{
		dbPath: dbPath,
		db:     db,
		guard:  guard,
		svc:    svc,
		mux:    mux,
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
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func (e *testEnv) doJSON(method, target, token string, headers map[string]string, payload any) *httptest.ResponseRecorder {
	var body []byte
	if payload != nil {
		body, _ = json.Marshal(payload)
	}
	req := httptest.NewRequest(method, target, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rr := httptest.NewRecorder()
	e.mux.ServeHTTP(rr, req)
	return rr
}

func TestAuthAndSpoofedHeadersFailClosed(t *testing.T) {
	env := newTestEnv(t, 50, 100)

	// 1. Missing bearer token -> 401
	rr := env.doJSON(http.MethodGet, CanonicalRoute, "", nil, nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d: %s", rr.Code, rr.Body.String())
	}
	if got := rr.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", got)
	}

	// 2. Viewer role attempting POST -> 403
	viewerTok := env.issueToken(t, "tenant-a", "actor-viewer", "viewer")
	rr = env.doJSON(http.MethodPost, CanonicalRoute, viewerTok, nil, map[string]any{
		"device_id": "dev-1",
	})
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d: %s", rr.Code, rr.Body.String())
	}

	// 3. Valid Bearer token with spoofed X-Tenant-Id -> 401 fail-closed
	adminTok := env.issueToken(t, "tenant-a", "actor-admin", "admin")
	rr = env.doJSON(http.MethodGet, AliasRoute, adminTok, map[string]string{
		"X-Tenant-Id": "tenant-evil",
	}, nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for spoofed X-Tenant-Id, got %d: %s", rr.Code, rr.Body.String())
	}

	// 4. Valid Bearer token with spoofed X-Actor-Id -> 401 fail-closed
	rr = env.doJSON(http.MethodGet, CanonicalRoute, adminTok, map[string]string{
		"X-Actor-Id": "actor-evil",
	}, nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for spoofed X-Actor-Id, got %d: %s", rr.Code, rr.Body.String())
	}
}

func TestCRUDIdempotencyEncryptionOptimisticLockAndSoftDelete(t *testing.T) {
	env := newTestEnv(t, 50, 100)
	tok := env.issueToken(t, "tenant-a", "actor-1", "admin")

	pushServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))
	defer pushServer.Close()

	const rawP256DH = "BNcRdreALRFXTkOOUHK1EtK2wtaz5Ry4YfYCA_0QTpQtUbVlUls0VJXg7A8u-Ts1XbjhazAkj7I99e8QcYP7DkM"
	const rawAuth = "tBHItJI5svbpez7KI4CCXg"

	createReq := map[string]any{
		"device_id":        "ios-safari-01",
		"platform":         "ios-pwa",
		"storage_backend":  "opfs",
		"opfs_cursor":      "opfs-001",
		"indexeddb_cursor": "idb-001",
		"push_endpoint":    pushServer.URL + "/push",
		"vapid_p256dh":     rawP256DH,
		"vapid_auth":       rawAuth,
		"notify_on_create": true,
	}

	// Create via canonical route with idempotency key.
	rr := env.doJSON(http.MethodPost, CanonicalRoute, tok, map[string]string{
		"Idempotency-Key": "idem-create-1",
	}, createReq)
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201 create, got %d: %s", rr.Code, rr.Body.String())
	}
	if got := rr.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", got)
	}
	if strings.Contains(rr.Body.String(), rawP256DH) || strings.Contains(rr.Body.String(), rawAuth) {
		t.Fatalf("response must never expose plaintext Web Push keys: %s", rr.Body.String())
	}

	var created CursorResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if created.FeatureID != FeatureID || created.APIVersion != APIVersion || created.EventType != CloudEventType {
		t.Fatalf("unexpected contract metadata: %+v", created)
	}
	if created.Cursor.Version != 1 || created.Cursor.MonotonicSeq != 1 {
		t.Fatalf("expected version=1 seq=1, got version=%d seq=%d", created.Cursor.Version, created.Cursor.MonotonicSeq)
	}
	if created.PushSubscription == nil || !created.PushSubscription.KeysEncrypted || created.PushSubscription.LastDispatchStatus != "sent" {
		t.Fatalf("unexpected push subscription view: %+v", created.PushSubscription)
	}

	// Verify encrypted VAPID secrets at rest in bbolt and round-trip decrypt with purpose key.
	var storedSub PushSubscriptionRecord
	err := env.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(bucketPushSubscriptions).Get(recordKey("tenant-a", created.PushSubscription.ID))
		if raw == nil {
			t.Fatal("expected encrypted push subscription in bbolt")
		}
		if bytes.Contains(raw, []byte(rawP256DH)) || bytes.Contains(raw, []byte(rawAuth)) {
			t.Fatal("plaintext Web Push keys found in bbolt storage")
		}
		return json.Unmarshal(raw, &storedSub)
	})
	if err != nil {
		t.Fatalf("read stored push sub: %v", err)
	}

	decP256DH, err := crypto.DecryptAESGCM(env.svc.pushKey, storedSub.P256DHCiphertext, pushAAD("tenant-a", created.Cursor.ID, "p256dh"))
	if err != nil || string(decP256DH) != rawP256DH {
		t.Fatalf("failed to decrypt p256dh: err=%v got=%q", err, string(decP256DH))
	}
	decAuth, err := crypto.DecryptAESGCM(env.svc.pushKey, storedSub.AuthCiphertext, pushAAD("tenant-a", created.Cursor.ID, "auth"))
	if err != nil || string(decAuth) != rawAuth {
		t.Fatalf("failed to decrypt auth: err=%v got=%q", err, string(decAuth))
	}

	// Idempotency replay with identical payload returns same 201 and same ID.
	replay := env.doJSON(http.MethodPost, CanonicalRoute, tok, map[string]string{
		"Idempotency-Key": "idem-create-1",
	}, createReq)
	if replay.Code != http.StatusCreated || replay.Body.String() != rr.Body.String() {
		t.Fatalf("expected identical idempotent replay, got %d: %s", replay.Code, replay.Body.String())
	}

	// Idempotency key reuse with different payload returns 409 Conflict.
	mismatchReq := map[string]any{
		"device_id": "ios-safari-different",
	}
	mismatch := env.doJSON(http.MethodPost, CanonicalRoute, tok, map[string]string{
		"Idempotency-Key": "idem-create-1",
	}, mismatchReq)
	if mismatch.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency payload mismatch, got %d: %s", mismatch.Code, mismatch.Body.String())
	}

	// GET via alias route.
	getRR := env.doJSON(http.MethodGet, AliasRoute+"/"+created.Cursor.ID, tok, nil, nil)
	if getRR.Code != http.StatusOK {
		t.Fatalf("expected 200 GET via alias route, got %d: %s", getRR.Code, getRR.Body.String())
	}

	// PATCH advance cursor with valid version=1 -> version=2, seq=2.
	patchRR := env.doJSON(http.MethodPatch, AliasRoute+"/"+created.Cursor.ID, tok, nil, map[string]any{
		"version":          1,
		"opfs_cursor":      "opfs-002",
		"indexeddb_cursor": "idb-002",
		"storage_backend":  "hybrid",
		"notify_push":      true,
	})
	if patchRR.Code != http.StatusOK {
		t.Fatalf("expected 200 PATCH advance, got %d: %s", patchRR.Code, patchRR.Body.String())
	}
	var updated CursorResponse
	if err := json.Unmarshal(patchRR.Body.Bytes(), &updated); err != nil {
		t.Fatalf("decode patch response: %v", err)
	}
	if updated.Cursor.Version != 2 || updated.Cursor.MonotonicSeq <= created.Cursor.MonotonicSeq || updated.Cursor.OPFSCursor != "opfs-002" {
		t.Fatalf("unexpected updated cursor: %+v", updated.Cursor)
	}

	// PATCH with stale version=1 -> 409 Conflict.
	conflictRR := env.doJSON(http.MethodPatch, CanonicalRoute+"/"+created.Cursor.ID, tok, nil, map[string]any{
		"version":     1,
		"opfs_cursor": "opfs-stale",
	})
	if conflictRR.Code != http.StatusConflict {
		t.Fatalf("expected 409 optimistic lock conflict, got %d: %s", conflictRR.Code, conflictRR.Body.String())
	}

	// DELETE soft-deletes cursor and blocks resurrection.
	delRR := env.doJSON(http.MethodDelete, CanonicalRoute+"/"+created.Cursor.ID, tok, nil, nil)
	if delRR.Code != http.StatusOK {
		t.Fatalf("expected 200 DELETE, got %d: %s", delRR.Code, delRR.Body.String())
	}
	if got := env.doJSON(http.MethodGet, CanonicalRoute+"/"+created.Cursor.ID, tok, nil, nil); got.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after soft delete, got %d", got.Code)
	}
	if res := env.doJSON(http.MethodPatch, CanonicalRoute+"/"+created.Cursor.ID, tok, nil, map[string]any{
		"version":     updated.Cursor.Version + 1,
		"opfs_cursor": "resurrect",
	}); res.Code != http.StatusNotFound {
		t.Fatalf("expected 404 non-resurrection on PATCH after DELETE, got %d", res.Code)
	}
}

func TestCrossTenantIDORRateLimitDegradedFallbackAndPersistence(t *testing.T) {
	// Down relay server returns 503 to trigger CORE34_PROVIDER_UNAVAILABLE degraded fallback.
	downServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer downServer.Close()

	env := newTestEnv(t, 100, 100)
	tokA := env.issueToken(t, "tenant-a", "actor-a", "admin")
	tokB := env.issueToken(t, "tenant-b", "actor-b", "admin")

	// Register cursor on tenant-a with failing push relay -> queued offline degraded fallback.
	rr := env.doJSON(http.MethodPost, CanonicalRoute, tokA, nil, map[string]any{
		"device_id":        "android-chrome-99",
		"storage_backend":  "indexeddb",
		"indexeddb_cursor": "idb-99",
		"push_endpoint":    downServer.URL + "/push",
		"vapid_p256dh":     "p256dh-test-key-0123456789",
		"vapid_auth":       "auth-test-key-0123",
		"notify_on_create": true,
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201 with degraded fallback, got %d: %s", rr.Code, rr.Body.String())
	}
	var created CursorResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode degraded response: %v", err)
	}
	if !created.DegradedFallbackUsed || created.DegradedReason != DegradedReasonProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got used=%v reason=%q", DegradedReasonProviderUnavailable, created.DegradedFallbackUsed, created.DegradedReason)
	}
	if created.PushSubscription == nil || created.PushSubscription.LastDispatchStatus != "queued_offline" {
		t.Fatalf("expected queued_offline push status, got %+v", created.PushSubscription)
	}

	// Verify offline push queue entry exists in bbolt.
	queuedCount := 0
	_ = env.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(bucketPushQueue).ForEach(func(k, v []byte) error {
			queuedCount++
			return nil
		})
	})
	if queuedCount != 1 {
		t.Fatalf("expected 1 queued offline push alert in bbolt, got %d", queuedCount)
	}

	// SSRF protection rejects private IP push endpoints.
	ssrfRR := env.doJSON(http.MethodPost, CanonicalRoute, tokA, nil, map[string]any{
		"device_id":     "ssrf-device",
		"push_endpoint": "https://169.254.169.254/latest/meta-data/",
		"vapid_p256dh":  "k1",
		"vapid_auth":    "k2",
	})
	if ssrfRR.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 SSRF rejection, got %d: %s", ssrfRR.Code, ssrfRR.Body.String())
	}

	// Cross-tenant IDOR: tenant-b cannot list, get, patch, or delete tenant-a's cursor.
	listB := env.doJSON(http.MethodGet, CanonicalRoute, tokB, nil, nil)
	if listB.Code != http.StatusOK {
		t.Fatalf("expected 200 list for tenant-b, got %d", listB.Code)
	}
	var listResp ListCursorsResponse
	if err := json.Unmarshal(listB.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode listB: %v", err)
	}
	if listResp.Count != 0 {
		t.Fatalf("expected 0 items for tenant-b, got %d", listResp.Count)
	}
	if r := env.doJSON(http.MethodGet, CanonicalRoute+"/"+created.Cursor.ID, tokB, nil, nil); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", r.Code)
	}
	if r := env.doJSON(http.MethodPatch, CanonicalRoute+"/"+created.Cursor.ID, tokB, nil, map[string]any{"version": 1}); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant PATCH, got %d", r.Code)
	}
	if r := env.doJSON(http.MethodDelete, CanonicalRoute+"/"+created.Cursor.ID, tokB, nil, nil); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant DELETE, got %d", r.Code)
	}

	// Rate limit 429 check on a tightly limited service instance.
	rlEnv := newTestEnv(t, 0.1, 1)
	rlTok := rlEnv.issueToken(t, "tenant-rl", "actor-rl", "admin")
	first := rlEnv.doJSON(http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if first.Code != http.StatusOK {
		t.Fatalf("expected first request 200, got %d", first.Code)
	}
	second := rlEnv.doJSON(http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if second.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 rate limited, got %d: %s", second.Code, second.Body.String())
	}

	// bbolt persistence across service close & reopen.
	dbPath := env.dbPath
	if err := env.db.Close(); err != nil {
		t.Fatalf("close db: %v", err)
	}
	reopenedDB, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("reopen db: %v", err)
	}
	defer func() { _ = reopenedDB.Close() }()

	reopenedGuard, err := auth.NewGuard(reopenedDB, []byte(testJWTSecret))
	if err != nil {
		t.Fatalf("reopen guard: %v", err)
	}
	reopenedSvc, err := NewService(Config{
		DB:                   reopenedDB,
		Guard:                reopenedGuard,
		MasterKey:            []byte(testMasterKey),
		AllowLoopbackForTest: true,
	})
	if err != nil {
		t.Fatalf("reopen service: %v", err)
	}
	reopenedMux := http.NewServeMux()
	reopenedSvc.RegisterRoutes(reopenedMux)

	req := httptest.NewRequest(http.MethodGet, CanonicalRoute+"/"+created.Cursor.ID, nil)
	req.Header.Set("Authorization", "Bearer "+tokA)
	recRR := httptest.NewRecorder()
	reopenedMux.ServeHTTP(recRR, req)
	if recRR.Code != http.StatusOK {
		t.Fatalf("expected 200 after bbolt reopen, got %d: %s", recRR.Code, recRR.Body.String())
	}
}
