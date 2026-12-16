package cmd

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/hiddify/hiddify-core/core/automated"
	"github.com/hiddify/hiddify-core/v2/hcommon"
	"github.com/hiddify/hiddify-core/v2/hcore"
	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

type syncOptions struct {
	dir, listen, core, tenant string
}

func init() {
	mainCommand.AddCommand(newConnectionSyncCommand())
}

func newConnectionSyncCommand() *cobra.Command {
	var opts syncOptions
	command := &cobra.Command{
		Use: "connection-sync", Short: "Synchronize tenant connection status over local REST and WebSocket APIs",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer cancel()
			return opts.run(ctx)
		},
	}
	flags := command.Flags()
	flags.StringVar(&opts.dir, "state-dir", "", "private directory with access.json and the state database")
	flags.StringVar(&opts.listen, "listen", "127.0.0.1:18094", "numeric loopback HTTP address")
	flags.StringVar(&opts.core, "core-addr", "", "optional loopback Core gRPC address with mutual TLS")
	flags.StringVar(&opts.tenant, "core-tenant", "", "catalog tenant receiving the optional local core feed")
	return command
}

func syncAddress(raw string) (netip.AddrPort, error) {
	addr, err := netip.ParseAddrPort(raw)
	if err != nil || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" {
		return netip.AddrPort{}, errors.New("connection sync requires a numeric loopback IP and port")
	}
	return addr, nil
}

// Trust just the configured core, using the same loopback SAN and pinned
// server certificate as the app. The client identity must already be trusted
// by that core. Never register identities or fall back to plaintext here.
func coreTransport(dir string) (credentials.TransportCredentials, error) {
	key := filepath.Join(dir, "core-client.key")
	if info, err := os.Lstat(key); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("a private core-client.key is required")
	}
	client, err := tls.LoadX509KeyPair(filepath.Join(dir, "core-client.crt"), key)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(dir, "core-server.crt"))
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("invalid core-server.crt")
	}
	pin, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(pin)
	return credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{client},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || !cs.PeerCertificates[0].Equal(pin) {
				return errors.New("unexpected core server certificate")
			}
			return nil
		},
	}), nil
}

func (o syncOptions) run(ctx context.Context) (err error) {
	bind, err := syncAddress(o.listen)
	if err != nil {
		return err
	}
	if o.dir == "" {
		return errors.New("--state-dir is required")
	}
	dir := filepath.Clean(o.dir)
	access, err := automated.LoadCatalog(dir)
	if err != nil {
		return err
	}
	if (o.core == "") != (o.tenant == "") || (o.tenant != "" && !access.HasTenant(o.tenant)) {
		return errors.New("supply --core-addr and a configured --core-tenant together")
	}
	var client hcore.CoreClient
	if o.core != "" {
		addr, err := syncAddress(o.core)
		if err != nil || addr.Port() == 0 || addr == bind {
			return errors.New("invalid loopback core address")
		}
		creds, err := coreTransport(dir)
		if err != nil {
			return err
		}
		conn, err := grpc.NewClient("passthrough:///"+addr.String(), grpc.WithNoProxy(), grpc.WithTransportCredentials(creds))
		if err != nil {
			return err
		}
		defer conn.Close()
		client = hcore.NewCoreClient(conn)
	}
	s, err := automated.Open(dir)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	ln, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(bind))
	if err != nil {
		return err
	}
	defer ln.Close()
	fmt.Fprintln(os.Stderr, "Connection sync listening on", ln.Addr())
	return serveSync(ctx, ln, s, access.Authenticate, client, o.tenant)
}

func serveSync(parent context.Context, ln net.Listener, s *automated.Service, auth automated.Authenticate, client hcore.CoreClient, tenant string) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	server := &http.Server{
		Handler:           http.NewCrossOriginProtection().Handler(automated.NewHandler(s, auth)),
		ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192,
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	// Mark any previous observation stale before accepting the first reader.
	if client != nil {
		if err := s.ObserveCore(tenant, automated.Unavailable); err != nil {
			return err
		}
	}
	httpDone := make(chan error, 1)
	go func() { httpDone <- server.Serve(ln) }()
	var coreDone chan error
	if client != nil {
		coreDone = make(chan error, 1)
		go func() { coreDone <- followCore(ctx, s, client, tenant) }()
	}
	var err error
	select {
	case <-ctx.Done():
	case err = <-httpDone:
	case err = <-coreDone:
		coreDone = nil
	}
	cancel()
	stop, finish := context.WithTimeout(context.Background(), 3*time.Second)
	defer finish()
	if shutdown := server.Shutdown(stop); shutdown != nil {
		err = errors.Join(err, shutdown, server.Close())
	}
	if coreDone != nil {
		err = errors.Join(err, <-coreDone)
	}
	return err
}

// The core owns connectivity. Only its state enum crosses this boundary.
// A lost stream invalidates the last success before reconnection begins.
func followCore(ctx context.Context, s *automated.Service, client hcore.CoreClient, tenant string) error {
	for ctx.Err() == nil {
		stream, err := client.CoreInfoListener(ctx, &hcommon.Empty{}, grpc.WaitForReady(true))
		if err == nil {
			for {
				info, err := stream.Recv()
				if err != nil {
					break
				}
				state, known := hcore.CoreStates_name[int32(info.GetCoreState())]
				if !known {
					state = automated.Unavailable
				}
				if err := s.ObserveCore(tenant, state); err != nil {
					return err
				}
			}
		}
		if err := s.ObserveCore(tenant, automated.Unavailable); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Second):
		}
	}
	return nil
}
