package cmd

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/hiddify/hiddify-core/core/automated"
	"github.com/hiddify/hiddify-core/v2/hcommon"
	"github.com/hiddify/hiddify-core/v2/hcore"
	"github.com/hiddify/hiddify-core/v2/hutils"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func TestSyncOptions(t *testing.T) {
	for _, listen := range []string{"0.0.0.0:8081", "[::]:1234", "localhost:10", "[::1%lo]:1", "127.0.0.1"} {
		_, err := syncAddress(listen)
		require.Error(t, err)
	}
	_, err := syncAddress("[::1]:18094")
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	const bind = "127.0.0.1:0"
	require.Error(t, (syncOptions{listen: bind}).run(t.Context()))
	require.Error(t, (syncOptions{listen: bind, dir: dir}).run(t.Context()))
	data := fmt.Sprintf(`[{"tenant":"red","token_sha256":%q}]`, strings.Repeat("a", 64))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "access.json"), []byte(data), 0600))
	for _, opts := range []syncOptions{
		{dir, "0.0.0.0:0", "", ""},
		{dir, bind, "", "red"},
		{dir, bind, "127.0.0.1:1", ""},
		{dir, bind, "127.0.0.1:1", "unknown"},
		{dir, bind, "0.0.0.0:1", "red"},
		{dir, bind, bind, "red"},
		{dir, "127.0.0.1:1", "127.0.0.1:1", "red"},
	} {
		require.Error(t, opts.run(t.Context()))
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	opts := syncOptions{dir, bind, "127.0.0.1:1", "red"}
	require.Error(t, opts.run(ctx))
	prepareSyncTLS(t, dir)
	require.NoError(t, opts.run(ctx))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "core-server.crt"), []byte("invalid"), 0600))
	require.Error(t, opts.run(ctx))
	registered, _, err := mainCommand.Find([]string{"connection-sync"})
	require.NoError(t, err)
	require.Equal(t, "connection-sync", registered.Name())
	command := newConnectionSyncCommand()
	command.SetContext(ctx)
	require.NoError(t, command.Flags().Set("state-dir", dir))
	require.NoError(t, command.Flags().Set("listen", bind))
	require.NoError(t, command.RunE(command, nil))
}

func prepareSyncTLS(t *testing.T, dir string) credentials.TransportCredentials {
	t.Helper()
	server, err := hutils.GenerateCertificatePair()
	require.NoError(t, err)
	client, err := hutils.GenerateCertificatePair()
	require.NoError(t, err)
	for name, data := range map[string][]byte{
		"core-server.crt": server.Certificate,
		"core-client.crt": client.Certificate,
		"core-client.key": client.PrivateKey,
	} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), data, 0600))
	}
	pair, err := tls.X509KeyPair(server.Certificate, server.PrivateKey)
	require.NoError(t, err)
	clients := x509.NewCertPool()
	require.True(t, clients.AppendCertsFromPEM(client.Certificate))
	return credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clients,
	})
}

// A nil observation ends the stream so the adapter must mark it unavailable
// and establish a new subscription before publishing a recovery.
type statusFeed struct {
	hcore.UnimplementedCoreServer
	observations chan *hcore.CoreInfoResponse
}

func (feed *statusFeed) CoreInfoListener(_ *hcommon.Empty, stream grpc.ServerStreamingServer[hcore.CoreInfoResponse]) error {
	for {
		select {
		case <-stream.Context().Done():
			return stream.Context().Err()
		case info := <-feed.observations:
			if info == nil {
				return nil
			}
			if err := stream.Send(info); err != nil {
				return err
			}
		}
	}
}

func TestLocalFeedToWebSocket(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	feed := &statusFeed{observations: make(chan *hcore.CoreInfoResponse, 4)}
	dir := t.TempDir()
	server := grpc.NewServer(grpc.Creds(prepareSyncTLS(t, dir)))
	hcore.RegisterCoreServer(server, feed)
	go server.Serve(upstream)
	defer server.Stop()
	creds, err := coreTransport(dir)
	require.NoError(t, err)
	// Another well-formed loopback certificate cannot impersonate the
	// expected core, even with the right host name and client identity.
	clientPEM, err := os.ReadFile(filepath.Join(dir, "core-client.crt"))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "core-server.crt"), clientPEM, 0600))
	mismatched, err := coreTransport(dir)
	require.NoError(t, err)
	raw, err := net.DialTimeout("tcp", upstream.Addr().String(), time.Second)
	require.NoError(t, err)
	defer raw.Close()
	_, _, err = mismatched.ClientHandshake(ctx, upstream.Addr().String(), raw)
	require.ErrorAs(t, err, new(x509.UnknownAuthorityError))

	cc, err := grpc.NewClient("passthrough:///"+upstream.Addr().String(), grpc.WithNoProxy(), grpc.WithTransportCredentials(creds))
	require.NoError(t, err)
	defer cc.Close()
	s, err := automated.Open(t.TempDir())
	require.NoError(t, err)
	defer s.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	done := make(chan error, 1)
	auth := func(token string) (string, string, bool) { return "red", "", token == "viewer" }
	go func() { done <- serveSync(ctx, ln, s, auth, hcore.NewCoreClient(cc), "red") }()
	conn, _, err := websocket.Dial(ctx, "ws://"+ln.Addr().String()+automated.Path+"/events", &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer viewer"}},
	})
	require.NoError(t, err)
	defer conn.CloseNow()
	const secret = "private core message"
	read := func(revision uint64, state string, available, fallback bool) {
		t.Helper()
		kind, raw, err := conn.Read(ctx)
		require.NoError(t, err)
		require.Equal(t, websocket.MessageBinary, kind)
		require.NotContains(t, string(raw), secret)
		var frame struct {
			Snapshot *automated.Snapshot
			Delta    *automated.Change
		}
		require.NoError(t, json.Unmarshal(raw, &frame))
		var entry automated.Entry
		if revision == 1 {
			require.NotNil(t, frame.Snapshot)
			require.Len(t, frame.Snapshot.Groups, 1)
			entry = frame.Snapshot.Groups[0]
		} else {
			require.NotNil(t, frame.Delta)
			require.Equal(t, revision, frame.Delta.Revision)
			entry = frame.Delta.Entry
		}
		require.Equal(t, automated.Entry{Group: "local-core", Source: "local-core", Clock: revision, State: state, Available: available, DegradedFallbackUsed: fallback}, entry)
	}
	read(1, automated.Unavailable, false, true)
	send := func(state hcore.CoreStates) {
		feed.observations <- &hcore.CoreInfoResponse{CoreState: state, Message: secret}
	}
	send(hcore.CoreStates_STARTED)
	read(2, "STARTED", true, false)
	send(hcore.CoreStates_STARTED)
	start := time.Now()
	send(hcore.CoreStates_NO_AVAILABLE_PROXIES)
	read(3, "NO_AVAILABLE_PROXIES", false, true)
	t.Logf("pool failure to client: %v", time.Since(start))
	send(hcore.CoreStates_STARTED)
	read(4, "STARTED", true, false)
	start = time.Now()
	feed.observations <- nil
	read(5, automated.Unavailable, false, true)
	t.Logf("stream loss to client: %v", time.Since(start))
	send(hcore.CoreStates_STARTED)
	read(6, "STARTED", true, false)
	send(hcore.CoreStates(999))
	read(7, automated.Unavailable, false, true)
	blue, err := s.Snapshot("blue")
	require.NoError(t, err)
	require.Empty(t, blue.Groups)
	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("service did not shut down")
	}
}
