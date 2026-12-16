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
	"strings"
	"syscall"
	"time"

	"github.com/hiddify/hiddify-core/core/dedicated"
	"github.com/hiddify/hiddify-core/v2/hcore"
	"github.com/spf13/cobra"
	"google.golang.org/protobuf/encoding/protojson"
)

func init() {
	mainCommand.AddCommand(regionalCommand())
}

func regionalCommand() *cobra.Command {
	var dir, listen, model, poolState string
	cmd := &cobra.Command{
		Use: "regional-health", Short: "Analyze redacted regional service health reports on loopback",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return serveRegional(ctx, dir, listen, model, cmd.ErrOrStderr())
		},
	}
	cmd.Flags().StringVar(&listen, "listen", "127.0.0.1:18095", "numeric loopback address and port")
	cmd.Flags().StringVar(&dir, "state-dir", "", "private directory with access.json and the report database")
	cmd.Flags().StringVar(&model, "r38-socket", "", "optional Unix socket of a trusted local structured-output adapter")
	project := &cobra.Command{
		Use: "project", Short: "Redact a completed ServiceCheckReport from stdin for regional analysis",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return projectRegional(cmd.InOrStdin(), cmd.OutOrStdout(), poolState)
		},
	}
	project.Flags().StringVar(&poolState, "pool-state", "OFFLINE", "reported pool health (READY, DEGRADED or OFFLINE)")
	cmd.AddCommand(project)
	return cmd
}

// Project the core's completed report locally. Nothing in this command
// starts service checks. Never pass through raw errors, steps or addresses.
func projectRegional(in io.Reader, out io.Writer, state string) error {
	const maxInput = 2 << 20
	data, err := io.ReadAll(io.LimitReader(in, maxInput+1))
	var core hcore.ServiceCheckReport
	if err != nil || len(data) > maxInput || protojson.Unmarshal(data, &core) != nil || !core.GetDone() {
		return dedicated.ErrInvalid
	}
	region := core.GetAddress().GetCountryCode()
	if region == "" {
		region = "ZZ"
	}
	report := dedicated.Report{Version: dedicated.Version, Region: region, PoolState: state}
	for _, check := range core.GetResults() {
		status := strings.TrimPrefix(check.GetStatus().String(), "SERVICE_STATUS_")
		report.Observations = append(report.Observations, status)
	}
	if err := report.Validate(); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(report)
}

func serveRegional(ctx context.Context, dir, listen, model string, log io.Writer) (err error) {
	addr, err := netip.ParseAddrPort(listen)
	if err != nil || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" {
		return errors.New("regional health requires a numeric loopback IP and port")
	}
	service, err := dedicated.Open(dir, model)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, service.Close()) }()
	ln, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
	if err != nil {
		return err
	}
	defer ln.Close()
	server := &http.Server{
		Handler:           http.NewCrossOriginProtection().Handler(service),
		ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 6 * time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192,
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	fmt.Fprintln(log, "Regional health listening on", ln.Addr())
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
