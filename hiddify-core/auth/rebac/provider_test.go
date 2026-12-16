package rebac

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"net"
	"sync"
	"testing"
	"time"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
	"github.com/coreos/go-oidc/v3/oidc"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/hiddify/hiddify-core/auth/rebac/contract"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

type ownerStub struct {
	v1.UnimplementedPermissionsServiceServer
	mu         sync.Mutex
	calls      []*v1.CheckPermissionRequest
	permission v1.CheckPermissionResponse_Permissionship
	err        error
}

func (s *ownerStub) set(p v1.CheckPermissionResponse_Permissionship, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.permission = p
	s.err = err
}

func (s *ownerStub) seen() []*v1.CheckPermissionRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*v1.CheckPermissionRequest(nil), s.calls...)
}

func (s *ownerStub) CheckPermission(_ context.Context, q *v1.CheckPermissionRequest) (*v1.CheckPermissionResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, q)
	return &v1.CheckPermissionResponse{Permissionship: s.permission, CheckedAt: &v1.ZedToken{Token: "revision"}}, s.err
}

const granted = v1.CheckPermissionResponse_PERMISSIONSHIP_HAS_PERMISSION

func remoteConfig() Config {
	return Config{Port: 9149, Tenant: "acme", R22: &R22Config{Issuer: "https://id.example.org", Audience: "vipro", JWKS: "https://id.example.org/keys", Subject: "desktop-user", UserID: "r22-user", Endpoint: "auth.example.org:443", Token: rand.Text(), HealthURL: "https://auth.example.org/healthz"}}
}

func setupRemote(t *testing.T) (*adapter, *ownerStub, func(string, string, string, int64) string) {
	t.Helper()
	a := newAdapter(remoteConfig())
	a.backoff = func(context.Context, int) error { return nil }
	fake := &ownerStub{permission: granted}
	listener := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	v1.RegisterPermissionsServiceServer(srv, fake)
	go srv.Serve(listener)
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient("passthrough:///owner", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }))
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	a.client = v1.NewPermissionsServiceClient(conn)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	cfg := a.config.R22
	a.verifier = oidc.NewVerifier(cfg.Issuer, &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}, &oidc.Config{ClientID: cfg.Audience})
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
	require.NoError(t, err)
	return a, fake, func(tenant, subject, audience string, expiry int64) string {
		token, err := jwt.Signed(signer).Claims(map[string]any{"iss": cfg.Issuer, "sub": subject, "aud": audience, "exp": expiry, "tenant_id": tenant}).Serialize()
		require.NoError(t, err)
		return token
	}
}

func TestOWN19SignedIdentityAndPermissionContract(t *testing.T) {
	a, owner, sign := setupRemote(t)
	exp := time.Now().Add(time.Hour).Unix()
	valid := sign("acme", "desktop-user", "vipro", exp)
	read, run := query(contract.Read), query(contract.Run)
	for _, token := range []string{sign("other", "desktop-user", "vipro", exp), sign("acme", "another", "vipro", exp),
		sign("acme", "desktop-user", "other", exp), sign("acme", "desktop-user", "vipro", 1), "corrupt"} {
		ask(t, a, read, token, 401)
	}
	wrong := run
	wrong.Tenant = "other"
	ask(t, a, wrong, valid, 403)
	require.Empty(t, owner.seen())
	read.ZedToken = "min"
	d := ask(t, a, read, valid, 200)
	require.Equal(t, "revision", d.ZedToken)
	require.Empty(t, d.Ticket)
	require.NotEmpty(t, ask(t, a, run, valid, 200).Ticket)
	calls := owner.seen()
	require.Len(t, calls, 2)
	for _, call := range calls {
		require.Equal(t, "organization", call.Resource.ObjectType)
		require.Equal(t, "acme", call.Resource.ObjectId)
		require.Equal(t, "user", call.Subject.Object.ObjectType)
		require.Equal(t, "r22-user", call.Subject.Object.ObjectId)
		require.Empty(t, call.Subject.OptionalRelation)
	}
	require.Equal(t, "product_member", calls[0].Permission)
	require.Equal(t, "min", calls[0].Consistency.GetAtLeastAsFresh().Token)
	require.Equal(t, "manage", calls[1].Permission)
	require.True(t, calls[1].Consistency.GetFullyConsistent())
	run.ZedToken = "old"
	ask(t, a, run, valid, 400)
	for _, p := range []v1.CheckPermissionResponse_Permissionship{v1.CheckPermissionResponse_PERMISSIONSHIP_NO_PERMISSION, v1.CheckPermissionResponse_PERMISSIONSHIP_CONDITIONAL_PERMISSION, v1.CheckPermissionResponse_PERMISSIONSHIP_UNSPECIFIED} {
		owner.set(p, nil)
		ask(t, a, read, valid, 403)
	}
	owner.set(0, status.Error(codes.PermissionDenied, "do not retry"))
	ask(t, a, read, valid, 403)
	require.Len(t, owner.seen(), 6)
}

func TestFallbackDrillAndRecovery(t *testing.T) {
	a, owner, sign := setupRemote(t)
	now := time.Now()
	a.now = func() time.Time { return now }
	valid := sign("acme", "desktop-user", "vipro", now.Add(time.Hour).Unix())
	probes := 0
	a.healthy = func(context.Context) bool { probes++; return probes == 2 }
	read, run := query(contract.Read), query(contract.Run)
	ask(t, a, read, valid, 200)
	require.True(t, owner.seen()[0].Consistency.GetFullyConsistent())
	owner.set(0, status.Error(codes.Unavailable, "offline"))
	require.True(t, ask(t, a, read, valid, 200).Degraded)
	require.Len(t, owner.seen(), 5)
	d := ask(t, a, run, valid, 503)
	require.Equal(t, "OWN19_PROVIDER_UNAVAILABLE", d.Code)
	require.True(t, d.Retryable)
	require.False(t, d.Degraded)
	fresh := read
	fresh.ZedToken = "min"
	ask(t, a, fresh, valid, 503)
	for range 2 {
		ask(t, a, run, valid, 503)
	}
	require.Len(t, owner.seen(), 21)
	now = now.Add(14 * time.Second)
	ask(t, a, run, valid, 503)
	require.Zero(t, probes)
	now = now.Add(time.Second)
	require.True(t, ask(t, a, read, valid, 200).Degraded)
	ask(t, a, run, valid, 503)
	require.Equal(t, 1, probes)
	require.Len(t, owner.seen(), 21)
	owner.set(granted, nil)
	now = now.Add(15 * time.Second)
	ask(t, a, run, valid, 200)
	require.Equal(t, 2, probes)
	require.Len(t, owner.seen(), 22)
	owner.set(0, status.Error(codes.ResourceExhausted, "busy"))
	now = now.Add(30 * time.Second)
	ask(t, a, read, valid, 503) // fallback reads never extend the original TTL
	require.Len(t, owner.seen(), 26)
	owner.set(granted, nil)
	ask(t, a, read, valid, 200)
	owner.set(v1.CheckPermissionResponse_PERMISSIONSHIP_NO_PERMISSION, nil)
	ask(t, a, read, valid, 403)
	owner.set(0, status.Error(codes.DeadlineExceeded, "timeout"))
	ask(t, a, read, valid, 503)
}

func TestBreakerUsesSlidingWindow(t *testing.T) {
	var l limiter
	now := time.Now()
	l.take(now)
	for range 4 {
		l.failed(now)
	}
	l.failed(now.Add(30 * time.Second))
	require.Len(t, l.failures, 1)
	require.True(t, l.probeAt.IsZero())
}
