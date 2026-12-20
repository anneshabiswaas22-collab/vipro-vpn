// Part of #2 (R28-F19), Refs #18.
package f19onboarding

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/auth"
	vcrypto "github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
	"go.etcd.io/bbolt"
)

const (
	sampleWireGuard = "[Interface]\nPrivateKey = abcdef123456\nAddress = 10.77.0.2/32\n\n[Peer]\nPublicKey = fedcba654321\nEndpoint = vpn.example.net:51820\nAllowedIPs = 0.0.0.0/0\n"
	sampleSingBox   = `{"outbounds":[{"type":"vless","tag":"edge-1","server":"edge.example.net","server_port":443}]}`
	sampleOpenVPN   = "client\ndev tun\nproto udp\nremote vpn.example.net 1194\nnobind\n"
)

type testEnv struct {
	dbPath    string
	db        *bbolt.DB
	guard     *auth.Guard
	svc       *Service
	mux       *http.ServeMux
	secret    []byte
	masterKey []byte
}

func newTestEnv(t *testing.T, rate float64, burst int) *testEnv {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "f19_test.db")
	secret := []byte("0123456789abcdef0123456789abcdef")
	masterKey := []byte("fedcba9876543210fedcba9876543210")
	return reopenTestEnv(t, dbPath, secret, masterKey, rate, burst)
}

func reopenTestEnv(t *testing.T, dbPath string, secret, masterKey []byte, rate float64, burst int) *testEnv {
	t.Helper()
	db, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("open bbolt: %v", err)
	}
	guard, err := auth.NewGuard(db, secret)
	if err != nil {
		t.Fatalf("new guard: %v", err)
	}
	limiter := ratelimit.NewLimiter(rate, burst)
	svc, err := NewService(db, guard, limiter, masterKey)
	if err != nil {
		_ = db.Close()
		t.Fatalf("NewService: %v", err)
	}
	mux := http.NewServeMux()
	svc.RegisterRoutes(mux)
	return &testEnv{
		dbPath:    dbPath,
		db:        db,
		guard:     guard,
		svc:       svc,
		mux:       mux,
		secret:    secret,
		masterKey: masterKey,
	}
}

func (e *testEnv) close() {
	if e.db != nil {
		_ = e.db.Close()
		e.db = nil
	}
}

func (e *testEnv) tokenFor(t *testing.T, tenantID, actorID, role string) string {
	t.Helper()
	p := auth.Principal{
		TenantID: tenantID,
		ActorID:  actorID,
		Roles:    []string{role},
	}
	tok, err := e.guard.IssueSessionToken(p, time.Hour)
	if err != nil {
		t.Fatalf("IssueSessionToken: %v", err)
	}
	return tok
}

func (e *testEnv) doJSON(method, path, token string, body any, headers map[string]string) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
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

// --- Tier 1: Unit Tests ---

func TestValidateStageTransition(t *testing.T) {
	validChain := []struct {
		from string
		to   string
	}{
		{StageDiscovered, StageImported},
		{StageImported, StageConfigured},
		{StageConfigured, StageVerified},
		{StageVerified, StageCompleted},
	}
	for _, tc := range validChain {
		if err := ValidateStageTransition(tc.from, tc.to); err != nil {
			t.Fatalf("expected valid transition %s -> %s, got %v", tc.from, tc.to, err)
		}
	}

	invalid := []struct {
		from string
		to   string
	}{
		{StageDiscovered, StageConfigured},
		{StageDiscovered, StageCompleted},
		{StageImported, StageDiscovered},
		{StageCompleted, StageVerified},
		{StageImported, StageImported},
		{"UNKNOWN", StageImported},
	}
	for _, tc := range invalid {
		if err := ValidateStageTransition(tc.from, tc.to); err == nil {
			t.Fatalf("expected error for invalid transition %s -> %s", tc.from, tc.to)
		}
	}
}

func TestParseProfile(t *testing.T) {
	wg, err := ParseProfile("", sampleWireGuard)
	if err != nil {
		t.Fatalf("wireguard parse failed: %v", err)
	}
	if wg.Format != FormatWireGuard || wg.InterfaceCount != 1 || wg.PeerCount != 1 {
		t.Fatalf("unexpected wireguard result: %+v", wg)
	}
	if wg.SHA256 != vcrypto.SHA256Hex([]byte(sampleWireGuard[:len(sampleWireGuard)-1])) {
		t.Fatalf("wireguard sha256 mismatch: got %s", wg.SHA256)
	}

	sb, err := ParseProfile(FormatSingBox, sampleSingBox)
	if err != nil {
		t.Fatalf("singbox parse failed: %v", err)
	}
	if sb.Format != FormatSingBox || sb.OutboundCount != 1 || sb.EndpointSummary != "edge.example.net:443" {
		t.Fatalf("unexpected singbox result: %+v", sb)
	}

	ov, err := ParseProfile("", sampleOpenVPN)
	if err != nil {
		t.Fatalf("openvpn parse failed: %v", err)
	}
	if ov.Format != FormatOpenVPN || ov.RemoteCount != 1 {
		t.Fatalf("unexpected openvpn result: %+v", ov)
	}

	badCases := []struct {
		format string
		raw    string
	}{
		{"", ""},
		{FormatWireGuard, "[Interface]\nPrivateKey = only-iface\n"},
		{FormatSingBox, `{"outbounds":[]}`},
		{FormatSingBox, `{not-json`},
		{FormatOpenVPN, "client\ndev tun\nproto udp\n"},
		{"pptp", "remote example.com"},
	}
	for _, bc := range badCases {
		if _, err := ParseProfile(bc.format, bc.raw); err == nil {
			t.Fatalf("expected error for format=%q raw=%q", bc.format, bc.raw)
		}
	}
}

// --- Tier 2: Integration Tests (bbolt reopen, optimistic locking, soft-delete non-resurrection) ---

func TestBboltPersistenceReopenAndOutbox(t *testing.T) {
	env := newTestEnv(t, 100, 100)
	tok := env.tokenFor(t, "tenant-a", "op-1", "operator")

	createResp := env.doJSON(http.MethodPost, CanonicalRoute+"/sessions", tok, map[string]any{
		"session_id":  "sess-persist-1",
		"template_id": "tpl-wireguard-standard",
	}, nil)
	if createResp.Code != http.StatusCreated {
		t.Fatalf("create session expected 201, got %d: %s", createResp.Code, createResp.Body.String())
	}

	impResp := env.doJSON(http.MethodPost, CanonicalRoute+"/import", tok, map[string]any{
		"session_id": "sess-persist-1",
		"profile":    sampleWireGuard,
		"version":    1,
	}, nil)
	if impResp.Code != http.StatusOK {
		t.Fatalf("import expected 200, got %d: %s", impResp.Code, impResp.Body.String())
	}

	env.close()

	reopened := reopenTestEnv(t, env.dbPath, env.secret, env.masterKey, 100, 100)
	defer reopened.close()
	tok2 := reopened.tokenFor(t, "tenant-a", "op-1", "operator")

	getResp := reopened.doJSON(http.MethodGet, CanonicalRoute+"/sessions/sess-persist-1", tok2, nil, nil)
	if getResp.Code != http.StatusOK {
		t.Fatalf("get after reopen expected 200, got %d: %s", getResp.Code, getResp.Body.String())
	}
	var got OnboardingSession
	if err := json.Unmarshal(getResp.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal session: %v", err)
	}
	if got.Stage != StageImported || got.ProfileFormat != FormatWireGuard || got.Version != 2 || got.ProfileSHA256 == "" {
		t.Fatalf("unexpected persisted session: %+v", got)
	}

	var outboxCount int
	err := reopened.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(bucketOutbox).ForEach(func(_, v []byte) error {
			var ev CloudEventEnvelope
			if err := json.Unmarshal(v, &ev); err != nil {
				return err
			}
			if ev.Type != CloudEventType || ev.Signature == "" {
				t.Fatalf("invalid cloud event envelope: %+v", ev)
			}
			outboxCount++
			return nil
		})
	})
	if err != nil {
		t.Fatalf("read outbox: %v", err)
	}
	if outboxCount != 2 {
		t.Fatalf("expected 2 outbox events, got %d", outboxCount)
	}
}

func TestOptimisticLockAndSoftDeleteNonResurrection(t *testing.T) {
	env := newTestEnv(t, 100, 100)
	defer env.close()
	tok := env.tokenFor(t, "tenant-a", "admin-1", "admin")

	rr := env.doJSON(http.MethodPost, CanonicalRoute+"/sessions", tok, map[string]any{
		"session_id": "sess-lock-1",
	}, nil)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create expected 201, got %d", rr.Code)
	}

	// Advance to IMPORTED (version 1 -> 2).
	rr = env.doJSON(http.MethodPatch, CanonicalRoute+"/sessions/sess-lock-1", tok, map[string]any{
		"target_stage": StageImported,
		"version":      1,
	}, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("patch expected 200, got %d: %s", rr.Code, rr.Body.String())
	}

	// Stale version 1 must return 409.
	rr = env.doJSON(http.MethodPatch, CanonicalRoute+"/sessions/sess-lock-1", tok, map[string]any{
		"target_stage": StageConfigured,
		"version":      1,
	}, nil)
	if rr.Code != http.StatusConflict {
		t.Fatalf("stale version expected 409, got %d: %s", rr.Code, rr.Body.String())
	}

	// Soft-delete with current version 2.
	rr = env.doJSON(http.MethodDelete, CanonicalRoute+"/sessions/sess-lock-1", tok, map[string]any{
		"version": 2,
	}, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete expected 200, got %d: %s", rr.Code, rr.Body.String())
	}

	// Patch, delete, and re-create must all return 409 (non-resurrection).
	rr = env.doJSON(http.MethodPatch, CanonicalRoute+"/sessions/sess-lock-1", tok, map[string]any{
		"target_stage": StageConfigured,
		"version":      3,
	}, nil)
	if rr.Code != http.StatusConflict {
		t.Fatalf("patch after soft-delete expected 409, got %d", rr.Code)
	}
	rr = env.doJSON(http.MethodPost, CanonicalRoute+"/sessions", tok, map[string]any{
		"session_id": "sess-lock-1",
	}, nil)
	if rr.Code != http.StatusConflict {
		t.Fatalf("re-create after soft-delete expected 409, got %d", rr.Code)
	}
}

// --- Tier 3: HTTP Contract Tests ---

func TestHTTPContractsAndSecurity(t *testing.T) {
	env := newTestEnv(t, 100, 100)
	defer env.close()

	// 401 on missing auth.
	if rr := env.doJSON(http.MethodGet, CanonicalRoute+"/templates", "", nil, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("missing auth expected 401, got %d", rr.Code)
	}

	// 401 on spoofed identity headers without valid token.
	if rr := env.doJSON(http.MethodGet, CanonicalRoute+"/templates", "", nil, map[string]string{
		"X-Tenant-ID": "spoofed-tenant",
		"X-Actor-ID":  "spoofed-actor",
	}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("spoofed headers expected 401, got %d", rr.Code)
	}

	tokA := env.tokenFor(t, "tenant-a", "op-a", "operator")
	tokB := env.tokenFor(t, "tenant-b", "op-b", "operator")

	// Templates on alias route + Cache-Control: no-store.
	tplResp := env.doJSON(http.MethodGet, AliasRoute+"/templates", tokA, nil, nil)
	if tplResp.Code != http.StatusOK {
		t.Fatalf("alias templates expected 200, got %d", tplResp.Code)
	}
	if cc := tplResp.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", cc)
	}

	// 400 on malformed profile import.
	badImp := env.doJSON(http.MethodPost, CanonicalRoute+"/import", tokA, map[string]any{
		"session_id": "sess-bad",
		"format":     FormatSingBox,
		"profile":    `{"outbounds":[]}`,
	}, nil)
	if badImp.Code != http.StatusBadRequest {
		t.Fatalf("bad profile expected 400, got %d", badImp.Code)
	}

	// 201 + Idempotency-Key replay & 409 conflict.
	idemHeaders := map[string]string{"Idempotency-Key": "idem-f19-001"}
	first := env.doJSON(http.MethodPost, CanonicalRoute+"/sessions", tokA, map[string]any{
		"session_id": "sess-idem-1",
	}, idemHeaders)
	if first.Code != http.StatusCreated {
		t.Fatalf("first idempotent create expected 201, got %d", first.Code)
	}
	if cc := first.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", cc)
	}
	replay := env.doJSON(http.MethodPost, CanonicalRoute+"/sessions", tokA, map[string]any{
		"session_id": "sess-idem-1",
	}, idemHeaders)
	if replay.Code != http.StatusCreated {
		t.Fatalf("idempotent replay expected 201, got %d", replay.Code)
	}
	conflict := env.doJSON(http.MethodPost, CanonicalRoute+"/sessions", tokA, map[string]any{
		"session_id": "sess-idem-different",
	}, idemHeaders)
	if conflict.Code != http.StatusConflict {
		t.Fatalf("idempotent conflict expected 409, got %d", conflict.Code)
	}

	// Tenant isolation: tenant-b cannot read tenant-a's session.
	cross := env.doJSON(http.MethodGet, CanonicalRoute+"/sessions/sess-idem-1", tokB, nil, nil)
	if cross.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant GET expected 404, got %d", cross.Code)
	}
}

func TestRateLimit429(t *testing.T) {
	env := newTestEnv(t, 0.01, 1)
	defer env.close()
	tok := env.tokenFor(t, "tenant-rate", "op-r", "operator")

	if rr := env.doJSON(http.MethodGet, CanonicalRoute+"/templates", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("first request expected 200, got %d", rr.Code)
	}
	if rr := env.doJSON(http.MethodGet, CanonicalRoute+"/templates", tok, nil, nil); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("second request expected 429, got %d", rr.Code)
	}
}
