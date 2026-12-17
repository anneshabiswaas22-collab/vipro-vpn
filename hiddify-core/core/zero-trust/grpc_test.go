package zerotrust

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func progressClient(t *testing.T, service *Service) *grpc.ClientConn {
	t.Helper()
	l := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	RegisterGRPC(server, service, testAccess)
	go server.Serve(l)
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient("passthrough:///split-tunnel",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return l.DialContext(ctx) }))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	return conn
}

func startProgress(t *testing.T, conn *grpc.ClientConn, headers ...string) grpc.ClientStream {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	t.Cleanup(cancel)
	md := metadata.Pairs("x-tenant-id", "alpha")
	for _, header := range headers {
		md.Append("authorization", header)
	}
	stream, err := conn.NewStream(metadata.NewOutgoingContext(ctx, md),
		&grpc.StreamDesc{ServerStreams: true, ClientStreams: true},
		"/internal.core.v1.SplitTunnel/Progress")
	require.NoError(t, err)
	return stream
}

func TestGRPCProgressAndAuthorization(t *testing.T) {
	s := transportService(t)
	conn := progressClient(t, s)
	req, err := DecodeRequest(strings.NewReader(httpPolicy))
	require.NoError(t, err)
	first, err := s.Submit(t.Context(), "alpha", "first", req)
	require.NoError(t, err)
	second, err := s.Submit(t.Context(), "alpha", "second", req)
	require.NoError(t, err)
	for _, auth := range [][]string{nil, {"Bearer reader", "Bearer writer"}, {"Basic writer"}, {"Bearer invalid"}} {
		stream := startProgress(t, conn, auth...)
		err := stream.RecvMsg(new(wrapperspb.BytesValue))
		require.Equal(t, codes.Unauthenticated, status.Code(err))
	}

	stream := startProgress(t, conn, "Bearer reader")
	for _, id := range []string{first.ID, second.ID} {
		require.NoError(t, stream.SendMsg(wrapperspb.String(id)))
		for i, name := range []string{"queued", "running", "succeeded"} {
			var raw wrapperspb.BytesValue
			require.NoError(t, stream.RecvMsg(&raw))
			var event struct {
				Event string
				Job   Job
			}
			require.NoError(t, json.Unmarshal(raw.Value, &event))
			require.Equal(t, "com.aether.r28.zero_trust_enterprise_split_tunneling.v1", event.Event)
			require.Equal(t, id, event.Job.ID)
			require.Equal(t, i+1, event.Job.Sequence)
			require.Equal(t, name, event.Job.Status)
			require.NotEmpty(t, event.Job.AuditChecksum)
		}
	}
	require.NoError(t, stream.CloseSend())
	require.ErrorIs(t, stream.RecvMsg(new(wrapperspb.BytesValue)), io.EOF)

	// Both foreign and nonexistent jobs return the same redacted error.
	for _, id := range []string{first.ID, strings.Repeat("0", 64)} {
		stream := startProgress(t, conn, "Bearer other")
		require.NoError(t, stream.SendMsg(wrapperspb.String(id)))
		err := stream.RecvMsg(new(wrapperspb.BytesValue))
		require.Equal(t, codes.NotFound, status.Code(err))
		require.NotContains(t, err.Error(), id)
		var p problem
		require.NoError(t, json.Unmarshal([]byte(status.Convert(err).Message()), &p))
		require.Equal(t, "NOT_FOUND", p.Code)
		require.NotEmpty(t, p.CorrelationID)
	}
}

// Simulate a saturated gRPC send window. The handler must wait for the client
// or cancellation without opening another subscription in the meantime.
type stalledStream struct {
	grpc.ServerStream
	ctx   context.Context
	id    string
	reads int
}

func (s *stalledStream) Context() context.Context { return s.ctx }
func (s *stalledStream) RecvMsg(v any) error {
	s.reads++
	v.(*wrapperspb.StringValue).Value = s.id
	return nil
}
func (s *stalledStream) SendMsg(any) error {
	<-s.ctx.Done()
	return s.ctx.Err()
}

func TestGRPCBackpressureAndCancellation(t *testing.T) {
	s := transportService(t)
	req, err := DecodeRequest(strings.NewReader(httpPolicy))
	require.NoError(t, err)
	job, err := s.Submit(t.Context(), "alpha", "test", req)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	stream := &stalledStream{id: job.ID, ctx: metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer reader"))}
	require.ErrorIs(t, (&transport{s, testAccess}).progress(stream), context.DeadlineExceeded)
	require.Equal(t, 1, stream.reads)
}
