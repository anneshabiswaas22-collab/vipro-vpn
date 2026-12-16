package meter

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func checkClient(t testing.TB, s *Service) *grpc.ClientConn {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		if info.FullMethod != "/internal.core.v1.TenantMeter/Check" {
			return nil, status.Error(codes.Unimplemented, "wrong method")
		}
		return next(ctx, req)
	}))
	s.RegisterGRPC(server)
	go server.Serve(ln)
	t.Cleanup(server.Stop)
	cc, err := grpc.NewClient("passthrough:///"+ln.Addr().String(), grpc.WithNoProxy(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { cc.Close() })
	return cc
}

func TestGRPCAdmission(t *testing.T) {
	dir, key := setup(t)
	s := openTest(t, dir)
	cc := checkClient(t, s)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	red := metadata.AppendToOutgoingContext(ctx, "authorization", bearer("red-reader"))
	blue := metadata.AppendToOutgoingContext(ctx, "authorization", bearer("blue-admin"))
	for _, bad := range []context.Context{ctx, metadata.AppendToOutgoingContext(red, "authorization", bearer("blue-reader"))} {
		allowed, err := Check(bad, cc, 1)
		require.False(t, allowed)
		require.Equal(t, codes.Unauthenticated, status.Code(err))
	}
	l := s.ledgers[0]
	install(t, l, key)
	u := sample()
	_, _, err := l.apply("report", mutation{Reading: &u})
	require.NoError(t, err)
	for _, tc := range []struct {
		ctx     context.Context
		bytes   uint64
		allowed bool
	}{
		{red, 700, true}, {red, 701, false}, {blue, 0, false},
	} {
		allowed, err := Check(tc.ctx, cc, tc.bytes)
		require.NoError(t, err)
		require.Equal(t, tc.allowed, allowed)
	}
	l.now = func() time.Time { return time.UnixMilli(epoch + 60000) }
	allowed, err := Check(red, cc, 1)
	require.NoError(t, err)
	require.False(t, allowed)
	require.NoError(t, s.Close())
	allowed, err = Check(red, cc, 1)
	require.False(t, allowed)
	require.Equal(t, codes.Unavailable, status.Code(err))
}

func BenchmarkCachedGRPC(b *testing.B) {
	dir, key := setup(b)
	s := openTest(b, dir)
	l := s.ledgers[0]
	install(b, l, key)
	u := sample()
	_, _, err := l.apply("report", mutation{Reading: &u})
	require.NoError(b, err)
	cc := checkClient(b, s)
	ctx := metadata.AppendToOutgoingContext(b.Context(), "authorization", bearer("red-reader"))
	allowed, err := Check(ctx, cc, 1)
	require.NoError(b, err)
	require.True(b, allowed)
	timings := make([]time.Duration, b.N)
	b.ResetTimer()
	for i := range b.N {
		begin := time.Now()
		allowed, err := Check(ctx, cc, 1)
		if err != nil || !allowed {
			b.Fatal("denied")
		}
		timings[i] = time.Since(begin)
	}
	reportP99(b, timings)
}
