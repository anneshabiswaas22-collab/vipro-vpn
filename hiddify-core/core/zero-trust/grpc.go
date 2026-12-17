package zerotrust

import (
	"context"
	"encoding/json"
	"io"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const progressService = "internal.core.v1.SplitTunnel"
const ProgressMethod = "/" + progressService + "/Progress"

type progressServer interface {
	progress(grpc.ServerStream) error
}

// RegisterGRPC exposes a read-only bidirectional stream. Each StringValue job
// ID receives BytesValue JSON events through its terminal state before the
// server accepts the next ID. This bounds each stream to one subscription.
func RegisterGRPC(reg grpc.ServiceRegistrar, s *Service, auth Authenticate) {
	reg.RegisterService(&grpc.ServiceDesc{
		ServiceName: progressService,
		HandlerType: (*progressServer)(nil),
		Streams: []grpc.StreamDesc{{
			StreamName:    "Progress",
			ServerStreams: true,
			ClientStreams: true,
			Handler: func(srv any, stream grpc.ServerStream) error {
				return srv.(progressServer).progress(stream)
			},
		}},
	}, &transport{s, auth})
}

func (t *transport) progress(stream grpc.ServerStream) error {
	tenant, _, ok := t.authorize(metadata.ValueFromIncomingContext(stream.Context(), "authorization"))
	if !ok {
		return rpcError(codes.Unauthenticated, "UNAUTHORIZED", false)
	}
	for {
		var id wrapperspb.StringValue
		if err := stream.RecvMsg(&id); err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		if err := t.follow(stream, tenant, id.Value); err != nil {
			return err
		}
	}
}

func (t *transport) follow(stream grpc.ServerStream, tenant, id string) error {
	ctx, cancel := context.WithCancel(stream.Context())
	defer cancel()
	jobs, err := t.watch(ctx, tenant, id)
	if err != nil {
		f := classify(err)
		return rpcError(f.rpc, f.code, f.retryable)
	}
	for event := range jobs {
		data, err := event.grpcFrame()
		if err != nil {
			return rpcError(codes.Internal, "INTERNAL_ERROR", true)
		}
		// Let gRPC flow control apply backpressure before reading another job.
		if err := stream.SendMsg(wrapperspb.Bytes(data)); err != nil {
			return err
		}
		if terminalStatus(event.job.Status) {
			return nil
		}
	}
	if err := ctx.Err(); err != nil {
		return status.FromContextError(err).Err()
	}
	// An interrupted durable write cannot acknowledge a completed subscription.
	f := classify(ErrUnavailable)
	return rpcError(f.rpc, f.code, f.retryable)
}

func rpcError(code codes.Code, name string, retryable bool) error {
	payload, _ := json.Marshal(failure(name, retryable))
	return status.Error(code, string(payload))
}
