package hcore

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type unauthorisedCheckStream struct {
	grpc.ServerStreamingServer[ServiceCheckReport]
}

func (unauthorisedCheckStream) Context() context.Context { return context.Background() }

func TestServiceCheckRequiresManagedTicketBeforeAccessingCore(t *testing.T) {
	t.Setenv("VIPRO_REBAC_TENANT", "acme")
	t.Setenv("VIPRO_REBAC_PORT", "9149")
	err := new(CoreService).CheckServices(&ServiceCheckRequest{Tag: "private"}, unauthorisedCheckStream{})
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.NotContains(t, err.Error(), "private")
}
