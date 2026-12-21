package f42_sovereign_ha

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
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/ratelimit"
)

func newF42TestEnv(t *testing.T, dbPath string, limiter *ratelimit.Limiter) (*Service, *http.ServeMux, *auth.Guard, *bbolt.DB) {
	t.Helper()
	db, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("open bbolt: %v", err)
	}
	guard, err := auth.NewGuard(db, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		_ = db.Close()
		t.Fatalf("new guard: %v", err)
	}
	svc, err := NewService(Config{
		DB:                   db,
		Guard:                guard,
		Limiter:              limiter,
		AllowLoopbackForTest: true,
	})
	if err != nil {
		_ = db.Close()
		t.Fatalf("new service: %v", err)
	}
	mux := http.NewServeMux()
	svc.RegisterRoutes(mux)
	return svc, mux, guard, db
}

func issueF42Token(t *testing.T, g *auth.Guard, tenantID, actorID string, roles ...string) string {
	t.Helper()
	tok, err := g.IssueSessionToken(auth.Principal{TenantID: tenantID, ActorID: actorID, Roles: roles}, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return tok
}

func doF42Req(mux *http.ServeMux, method, path, token string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	return rr
}

func TestF42AuthRBACAndSpoofedHeadersFailClosed(t *testing.T) {
	_, mux, guard, db := newF42TestEnv(t, filepath.Join(t.TempDir(), "f42_auth.db"), nil)
	defer db.Close()

	body := []byte(`{"cluster_name":"eu-ha-1","leader_node_id":"node-1","peer_nodes":["node-1","node-2","node-3"]}`)
	if rr := doF42Req(mux, http.MethodPost, CanonicalRoute, "", body, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
	viewerTok := issueF42Token(t, guard, "tenant-a", "viewer-1", "viewer")
	if rr := doF42Req(mux, http.MethodPost, CanonicalRoute, viewerTok, body, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer POST, got %d", rr.Code)
	}
	adminTok := issueF42Token(t, guard, "tenant-a", "admin-1", "admin")
	if rr := doF42Req(mux, http.MethodGet, CanonicalRoute, adminTok, nil, map[string]string{"X-Tenant-Id": "evil"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on spoofed X-Tenant-Id, got %d", rr.Code)
	}
}

func TestF42CRUDEd25519IdempotencyOptimisticLockAndTombstone(t *testing.T) {
	svc, mux, guard, db := newF42TestEnv(t, filepath.Join(t.TempDir(), "f42_crud.db"), nil)
	defer db.Close()

	tok := issueF42Token(t, guard, "tenant-a", "ops-1", "operator")

	// Even peer count rejected -> 400
	if rr := doF42Req(mux, http.MethodPost, CanonicalRoute, tok, []byte(`{"cluster_name":"bad","leader_node_id":"n1","peer_nodes":["n1","n2"]}`), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for even Raft quorum, got %d", rr.Code)
	}

	createBody := []byte(`{"id":"ha-01","cluster_name":"prod-raft-eu","leader_node_id":"raft-1","peer_nodes":["raft-1","raft-2","raft-3"]}`)
	rr := doF42Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f42-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 201 no-store, got %d body=%s", rr.Code, rr.Body.String())
	}
	var created HACluster
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	if !svc.VerifySnapshotSignature(created) {
		t.Fatalf("expected valid Ed25519 snapshot signature")
	}

	// Idempotency replay & 409 mismatch
	rr = doF42Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, map[string]string{"Idempotency-Key": "idem-f42-1"})
	if rr.Code != http.StatusCreated || rr.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d", rr.Code)
	}
	diffBody := []byte(`{"id":"ha-02","cluster_name":"other","leader_node_id":"n1","peer_nodes":["n1","n2","n3"]}`)
	if rr := doF42Req(mux, http.MethodPost, CanonicalRoute, tok, diffBody, map[string]string{"Idempotency-Key": "idem-f42-1"}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on idempotency mismatch, got %d", rr.Code)
	}

	// Alias route GET + optimistic lock PATCH
	if rr := doF42Req(mux, http.MethodGet, AliasRoute+"/ha-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias GET, got %d", rr.Code)
	}
	if rr := doF42Req(mux, http.MethodPatch, CanonicalRoute+"/ha-01", tok, []byte(`{"version":1,"raft_term":2,"leader_node_id":"raft-2"}`), nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH v1, got %d", rr.Code)
	}
	if rr := doF42Req(mux, http.MethodPatch, CanonicalRoute+"/ha-01", tok, []byte(`{"version":1,"raft_term":3}`), nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale PATCH, got %d", rr.Code)
	}

	// Soft-delete non-resurrection
	if rr := doF42Req(mux, http.MethodDelete, CanonicalRoute+"/ha-01", tok, nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE, got %d", rr.Code)
	}
	if rr := doF42Req(mux, http.MethodGet, CanonicalRoute+"/ha-01", tok, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
	if rr := doF42Req(mux, http.MethodPost, CanonicalRoute, tok, createBody, nil); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tombstone resurrection, got %d", rr.Code)
	}
}

func TestF42IDORSSRFDegradedFallbackPersistenceAndRateLimit(t *testing.T) {
	peerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer peerSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "f42_persist.db")
	_, mux, guard, db := newF42TestEnv(t, dbPath, nil)
	tokA := issueF42Token(t, guard, "tenant-a", "admin-a", "admin")
	tokB := issueF42Token(t, guard, "tenant-b", "admin-b", "admin")

	ssrf := []byte(`{"cluster_name":"ssrf","leader_node_id":"n1","peer_nodes":["n1","n2","n3"],"peer_probe_url":"http://169.254.169.254/latest/meta-data"}`)
	if rr := doF42Req(mux, http.MethodPost, CanonicalRoute, tokA, ssrf, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d", rr.Code)
	}

	body, _ := json.Marshal(map[string]any{
		"id":             "ha-persist",
		"cluster_name":   "raft-persist",
		"leader_node_id": "n1",
		"peer_nodes":     []string{"n1", "n2", "n3"},
		"peer_probe_url": peerSrv.URL + "/healthz",
	})
	if rr := doF42Req(mux, http.MethodPost, CanonicalRoute, tokA, body, nil); rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	if rr := doF42Req(mux, http.MethodGet, CanonicalRoute+"/ha-persist", tokB, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-tenant GET, got %d", rr.Code)
	}

	rr := doF42Req(mux, http.MethodPost, CanonicalRoute+"/ha-persist/probe", tokA, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded probe, got %d", rr.Code)
	}
	var pr quorumProbeResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &pr)
	if !pr.DegradedFallbackUsed || pr.FallbackCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected degraded fallback %s, got %+v", ErrCodeProviderUnavailable, pr)
	}

	_ = db.Close()
	_, mux2, guard2, db2 := newF42TestEnv(t, dbPath, nil)
	defer db2.Close()
	tokA2 := issueF42Token(t, guard2, "tenant-a", "viewer-a", "viewer")
	rr = doF42Req(mux2, http.MethodGet, CanonicalRoute+"/ha-persist", tokA2, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after reopen, got %d", rr.Code)
	}
	var reloaded HACluster
	_ = json.Unmarshal(rr.Body.Bytes(), &reloaded)
	if !reloaded.DegradedFallbackUsed || reloaded.LastProbeCode != ErrCodeProviderUnavailable {
		t.Fatalf("expected persisted degraded state, got %+v", reloaded)
	}

	_, rlMux, rlGuard, rlDB := newF42TestEnv(t, filepath.Join(t.TempDir(), "f42_rl.db"), ratelimit.NewLimiter(0.01, 2))
	defer rlDB.Close()
	rlTok := issueF42Token(t, rlGuard, "tenant-rl", "viewer-rl", "viewer")
	_ = doF42Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	_ = doF42Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	rr = doF42Req(rlMux, http.MethodGet, CanonicalRoute, rlTok, nil, nil)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rr.Code)
	}
}
