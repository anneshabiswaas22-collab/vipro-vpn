// Command split-tunnel exposes an opt-in local route policy compiler.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/hiddify/hiddify-core/core/zero-trust"
	"google.golang.org/grpc"
)

func listen(address string) (net.Listener, error) {
	addr, err := netip.ParseAddrPort(address)
	if err != nil || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" {
		return nil, errors.New("listeners require a numeric loopback IP and port")
	}
	return net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
}

func serve(ctx context.Context, dir string, rest, rpc net.Listener) (err error) {
	defer rest.Close()
	defer rpc.Close()
	a, err := loadAccess(dir)
	if err != nil {
		return err
	}
	s, err := zerotrust.NewService(dir, a.available)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, s.Close()) }()

	web := &http.Server{
		Handler:           http.NewCrossOriginProtection().Handler(zerotrust.NewHandler(s, a.authenticate)),
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8192,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	prog := grpc.NewServer(grpc.MaxRecvMsgSize(1024), grpc.MaxConcurrentStreams(16), grpc.MaxHeaderListSize(8192))
	zerotrust.RegisterGRPC(prog, s, a.authenticate)
	log.Printf("Split-tunnel compiler HTTP on %s and gRPC on %s", rest.Addr(), rpc.Addr())
	done := make(chan error, 2)
	go func() { done <- web.Serve(rest) }()
	go func() { done <- prog.Serve(rpc) }()
	select {
	case err = <-done:
	case <-ctx.Done():
	}

	// Bound shutdown even for gRPC clients that keep sending IDs.
	stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	drained := make(chan struct{})
	go func() {
		prog.GracefulStop()
		close(drained)
	}()
	if e := web.Shutdown(stop); e != nil {
		err = errors.Join(err, e, web.Close())
	}
	select {
	case <-drained:
	case <-stop.Done():
		prog.Stop()
	}
	return err
}

func run(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("split-tunnel", flag.ContinueOnError)
	dir := flags.String("dir", "", "private directory containing access.json and job state")
	httpAddr := flags.String("http", "127.0.0.1:18092", "loopback REST address")
	grpcAddr := flags.String("grpc", "127.0.0.1:18093", "loopback gRPC address")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *dir == "" || flags.NArg() != 0 {
		return errors.New("usage: split-tunnel -dir DIRECTORY [-http IP:PORT] [-grpc IP:PORT]")
	}
	rest, err := listen(*httpAddr)
	if err != nil {
		return err
	}
	rpc, err := listen(*grpcAddr)
	if err != nil {
		rest.Close()
		return err
	}
	return serve(ctx, filepath.Clean(*dir), rest, rpc)
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:])
	cancel()
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		log.Fatal(err)
	}
}
