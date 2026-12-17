// Command dns-shield operates the optional loopback DNS policy scheduler.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"

	shield "github.com/hiddify/hiddify-core/core/dns-over-https"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	initMode := len(args) > 0 && args[0] == "init"
	if initMode {
		args = args[1:]
	}
	flags := flag.NewFlagSet("dns-shield [init]", flag.ContinueOnError)
	dir := flags.String("state-dir", "", "private state directory")
	listen := flags.String("listen", "127.0.0.1:18098", "numeric loopback address and port")
	var resolver, heartbeat, proxy string
	if initMode {
		flags.StringVar(&resolver, "resolver", "", "upstream DoH endpoint with a numeric IP and HTTPS path")
		flags.StringVar(&heartbeat, "pool-heartbeat", "", "absolute path of the core's running status file")
		flags.StringVar(&proxy, "mixed-proxy", "", "loopback SOCKS5 address and port for upstream traffic")
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	addr, err := netip.ParseAddrPort(*listen)
	if err != nil || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" || addr.Port() == 0 || *dir == "" || flags.NArg() != 0 {
		return shield.ErrInvalid
	}
	if initMode {
		return shield.Provision(*dir, addr, resolver, heartbeat, proxy)
	}
	s, err := shield.Open(*dir)
	if err != nil {
		return err
	}
	defer s.Close()
	ln, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
	if err != nil {
		return err
	}
	defer ln.Close()
	fmt.Fprintln(out, "DNS shield listening on", ln.Addr())
	return s.Serve(ctx, ln)
}
