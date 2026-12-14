package meter

import (
	"context"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const serviceName = "internal.core.v1.TenantMeter"
const CheckMethod = "/" + serviceName + "/Check"

// Check is an admission query, not a reservation. It never grants access
// when the RPC fails. Supply the bearer token via outgoing metadata.
func Check(ctx context.Context, cc grpc.ClientConnInterface, requested uint64) (bool, error) {
	var result wrapperspb.BoolValue
	err := cc.Invoke(ctx, CheckMethod, wrapperspb.UInt64(requested), &result)
	return err == nil && result.Value, err
}

type checker interface {
	check(context.Context, *wrapperspb.UInt64Value) (*wrapperspb.BoolValue, error)
}

func (s *Service) check(ctx context.Context, req *wrapperspb.UInt64Value) (*wrapperspb.BoolValue, error) {
	p, ok := s.authenticate(metadata.ValueFromIncomingContext(ctx, "authorization"))
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "UNAUTHORIZED")
	}
	d, _, err := p.ledger.check(req.GetValue())
	if err != nil {
		return nil, status.Error(codes.Unavailable, "OWN28_PROVIDER_UNAVAILABLE")
	}
	return wrapperspb.Bool(d.Allowed), nil
}

// Both wire types are standard protobuf wrappers. The meter has no
// dependency on the mobile app's generated RPC service or its credentials.
func (s *Service) RegisterGRPC(reg grpc.ServiceRegistrar) {
	reg.RegisterService(&grpc.ServiceDesc{
		ServiceName: serviceName, HandlerType: (*checker)(nil),
		Methods: []grpc.MethodDesc{{MethodName: "Check", Handler: func(srv any, ctx context.Context, decode func(any) error, intercept grpc.UnaryServerInterceptor) (any, error) {
			var request wrapperspb.UInt64Value
			if err := decode(&request); err != nil {
				return nil, err
			}
			if intercept == nil {
				return srv.(checker).check(ctx, &request)
			}
			return intercept(ctx, &request, &grpc.UnaryServerInfo{Server: srv, FullMethod: CheckMethod}, func(ctx context.Context, v any) (any, error) {
				return srv.(checker).check(ctx, v.(*wrapperspb.UInt64Value))
			})
		}}},
	}, s)
}
