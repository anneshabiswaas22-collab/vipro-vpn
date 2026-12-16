package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	meter "github.com/hiddify/hiddify-core/core/per-tenant"
	"github.com/hiddify/hiddify-core/v2/hcore"
	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protojson"
)

func init() {
	mainCommand.AddCommand(tenantMeterCommand())
}

func tenantMeterCommand() *cobra.Command {
	var dir, listen string
	command := &cobra.Command{
		Use: "tenant-meter", Short: "Serve signed bandwidth and abuse checks on loopback",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return runTenantMeter(ctx, dir, listen, cmd.ErrOrStderr())
		},
	}
	command.Flags().StringVar(&dir, "state-dir", "", "private operator directory with access.json")
	command.Flags().StringVar(&listen, "listen", "127.0.0.1:18096", "numeric loopback HTTP and gRPC address")
	var u meter.Sample
	project := &cobra.Command{
		Use: "project", Short: "Extract cumulative byte counters from one core SystemInfo JSON reading on stdin",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return projectMeter(cmd.InOrStdin(), cmd.OutOrStdout(), u)
		},
	}
	project.Flags().Uint64Var(&u.Session, "session", 0, "increasing core session number")
	project.Flags().Int64Var(&u.ObservedAt, "observed-at-ms", 0, "original observation time in Unix milliseconds")
	project.Flags().Uint64Var(&u.Abuse, "abuse-total", 0, "confirmed incident count in this session")
	project.Flags().StringVar(&u.Pool, "pool-state", "OFFLINE", "READY, DEGRADED or OFFLINE")
	_ = project.MarkFlagRequired("abuse-total")
	command.AddCommand(project)
	return command
}

// SystemInfo totals cover one core. Only project a dedicated tenant's
// instance. Never infer tenant identity from the profile or outbound.
func projectMeter(in io.Reader, out io.Writer, u meter.Sample) error {
	const limit = 64 << 10
	raw, err := io.ReadAll(io.LimitReader(in, limit+1))
	var info hcore.SystemInfo
	var fields map[string]any
	if err != nil || len(raw) > limit || protojson.Unmarshal(raw, &info) != nil ||
		json.Unmarshal(raw, &fields) != nil ||
		(fields["uplinkTotal"] == nil && fields["uplink_total"] == nil) ||
		(fields["downlinkTotal"] == nil && fields["downlink_total"] == nil) ||
		info.UplinkTotal < 0 || info.DownlinkTotal < 0 {
		return errors.New("invalid core counter reading")
	}
	u.Version = meter.Version
	u.Upload = uint64(info.UplinkTotal)
	u.Download = uint64(info.DownlinkTotal)
	if err := u.Validate(); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(u)
}

func runTenantMeter(ctx context.Context, dir, listen string, log io.Writer) (err error) {
	addr, err := netip.ParseAddrPort(listen)
	if err != nil || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" {
		return errors.New("tenant meter requires numeric loopback IP and port")
	}
	service, err := meter.Open(dir)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, service.Close()) }()
	ln, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
	if err != nil {
		return err
	}
	defer ln.Close()
	rpc := grpc.NewServer(grpc.MaxRecvMsgSize(128))
	defer rpc.Stop()
	service.RegisterGRPC(rpc)
	routes := http.NewServeMux()
	routes.Handle(meter.CheckMethod, rpc)
	routes.Handle("/", service)
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	server := &http.Server{
		Handler: http.NewCrossOriginProtection().Handler(routes), Protocols: &protocols,
		ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192,
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	fmt.Fprintln(log, "Tenant meter listening on", ln.Addr())
	done := make(chan error, 1)
	go func() { done <- server.Serve(ln) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(stop); err != nil {
			return errors.Join(err, server.Close())
		}
		return nil
	}
}
