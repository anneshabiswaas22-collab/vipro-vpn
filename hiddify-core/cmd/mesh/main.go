// Command mesh serves the opt-in, local mesh compilation API.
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

	mesh "github.com/hiddify/hiddify-core/core/multi-protocol"
)

func listen(address string) (net.Listener, error) {
	addr, err := netip.ParseAddrPort(address)
	if err != nil || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" {
		return nil, errors.New("-listen requires a numeric loopback IP and port")
	}
	return net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
}

func serve(ctx context.Context, dir string, listener net.Listener) (err error) {
	defer listener.Close()
	dir = filepath.Clean(dir)
	c, err := loadCredentials(dir)
	if err != nil {
		return err
	}
	service, err := mesh.NewService(dir, mesh.NewExecutor(c.resolve))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, service.Close()) }()
	server := &http.Server{
		Handler:           http.NewCrossOriginProtection().Handler(mesh.NewHandler(service, c.authenticate)),
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8192,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	log.Printf("Local mesh compiler listening on http://%s%s", listener.Addr(), mesh.Path)
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(stop); err != nil {
			_ = server.Close()
			return err
		}
		return nil
	}
}

func run(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("mesh", flag.ContinueOnError)
	dir := flags.String("dir", "", "private directory containing tenants.json and job state")
	address := flags.String("listen", "127.0.0.1:18091", "numeric loopback address and port")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *dir == "" || flags.NArg() != 0 {
		return errors.New("usage: mesh -dir DIRECTORY [-listen IP:PORT]")
	}
	listener, err := listen(*address)
	if err != nil {
		return err
	}
	return serve(ctx, *dir, listener)
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:])
	cancel()
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		log.Fatal(err)
	}
}
