package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hiddify/hiddify-core/core/zero-trust"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestStartup(t *testing.T) {
	dir := privateDir(t, "{}")
	require.ErrorIs(t, run(t.Context(), []string{"-help"}), flag.ErrHelp)
	require.Error(t, run(t.Context(), nil))
	require.Error(t, run(t.Context(), []string{"-dir", dir, "-http", "0.0.0.0:0"}))
	for _, addr := range []string{":0", "localhost:0", "[::]:0", "[::1%zone]:0", "192.0.2.1:0"} {
		require.ErrorContains(t, run(t.Context(), []string{"-dir", dir, "-http", "127.0.0.1:0", "-grpc", addr}), "loopback")
	}
	require.ErrorContains(t, run(t.Context(), []string{"-dir", dir, "-http", "127.0.0.1:0", "-grpc", "127.0.0.1:0"}), "access.json")
}

func TestSplitTunnelCommand(t *testing.T) {
	writer, wh := credential()
	reader, rh := credential()
	other, oh := credential()
	dir := privateDir(t, fmt.Sprintf(`{"red":{"writer_sha256":%q,"reader_sha256":%q},"blue":{"reader_sha256":%q}}`, wh, rh, oh))
	rest, err := listen("127.0.0.1:0")
	require.NoError(t, err)
	rpc, err := listen("127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serve(ctx, dir, rest, rpc) }()
	t.Cleanup(func() {
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(6 * time.Second):
			t.Error("shutdown did not complete")
		}
	})

	call := func(path, token, key string, status int) []byte {
		t.Helper()
		method, body := http.MethodGet, ""
		if key != "" {
			method = http.MethodPost
			body = `{"version":"internal.core.v1","rules":[{"cidr":"192.0.2.0/24","action":"tunnel"}]}`
		}
		req, err := http.NewRequestWithContext(ctx, method, "http://"+rest.Addr().String()+path, strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-Tenant", "red")
		if key != "" {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Idempotency-Key", key)
		}
		res, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		require.Equal(t, status, res.StatusCode)
		require.NotContains(t, string(data), token)
		return data
	}

	call(zerotrust.Path, reader, "demo-1", http.StatusForbidden)
	var job zerotrust.Job
	require.NoError(t, json.Unmarshal(call(zerotrust.Path, writer, "demo-1", http.StatusAccepted), &job))
	path := zerotrust.Path + "/" + job.ID
	call(path, other, "", http.StatusNotFound)
	events := call(path+"/events", reader, "", http.StatusOK)
	require.Contains(t, string(events), "degraded")

	// The same reader can get the terminal result over gRPC. A fresh heartbeat
	// affects new submissions only, so replaying the first job stays fail-closed.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "red.ready"), nil, 0600))
	conn, err := grpc.NewClient("passthrough:///"+rpc.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer conn.Close()
	auth := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+reader)
	stream, err := conn.NewStream(auth, &grpc.StreamDesc{ClientStreams: true, ServerStreams: true}, zerotrust.ProgressMethod)
	require.NoError(t, err)
	ip := netip.MustParseAddr("192.0.2.10")
	for _, tc := range []struct{ key, status, action string }{
		{"demo-1", "degraded", "block"},
		{"demo-2", "succeeded", "tunnel"},
	} {
		var accepted zerotrust.Job
		require.NoError(t, json.Unmarshal(call(zerotrust.Path, writer, tc.key, http.StatusAccepted), &accepted))
		require.NoError(t, stream.SendMsg(wrapperspb.String(accepted.ID)))
		for {
			var msg wrapperspb.BytesValue
			require.NoError(t, stream.RecvMsg(&msg))
			var item struct {
				Event string
				Job   zerotrust.Job
			}
			require.NoError(t, json.Unmarshal(msg.Value, &item))
			require.Equal(t, zerotrust.EventName, item.Event)
			require.Equal(t, accepted.ID, item.Job.ID)
			if item.Job.Status == "queued" || item.Job.Status == "running" {
				continue
			}
			require.Equal(t, tc.status, item.Job.Status)
			require.NotNil(t, item.Job.Plan)
			require.Equal(t, tc.action, item.Job.Plan.Decide(ip))
			break
		}
	}
	require.NoError(t, stream.CloseSend())
	require.ErrorIs(t, stream.RecvMsg(&wrapperspb.BytesValue{}), io.EOF)
}
