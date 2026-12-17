// Command hybrid-index serves a local, authenticated key-exchange index.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"

	hybrid "github.com/hiddify/hiddify-core/core/post-quantum"
	"github.com/sagernet/sing-box/option"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdin, os.Stdout); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	if len(args) > 0 && args[0] == "project" {
		return project(args[1:], in, out)
	}
	flags := flag.NewFlagSet("hybrid-index", flag.ContinueOnError)
	dir := flags.String("state-dir", "", "private operator directory")
	listen := flags.String("listen", "127.0.0.1:18097", "numeric loopback HTTPS and Flight listener")
	budget := flags.Int("memory-bytes", hybrid.DefaultBudget, "per-query in-memory rank budget before spill")
	if err := flags.Parse(args); err != nil {
		return err
	}
	addr, err := netip.ParseAddrPort(*listen)
	if err != nil || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" || flags.NArg() != 0 {
		return hybrid.ErrInvalid
	}
	s, err := hybrid.Open(*dir, *budget)
	if err != nil {
		return err
	}
	defer s.Close()
	ln, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
	if err != nil {
		return err
	}
	defer ln.Close()
	fmt.Fprintln(out, "Hybrid index listening on", ln.Addr())
	return s.Serve(ctx, ln)
}

// Read a single outbound TLS options object locally. Neither raw keys,
// hosts nor untrusted parser errors cross the projection boundary.
func project(args []string, in io.Reader, out io.Writer) error {
	flags := flag.NewFlagSet("project", flag.ContinueOnError)
	subject := flags.Int("subject", 0, "tenant-local integer subject")
	at := flags.Int64("observed-ms", 0, "observation time in Unix milliseconds")
	transport := flags.String("transport", "", "tcp or quic")
	if err := flags.Parse(args); err != nil {
		return err
	}
	const limit = 256 << 10
	raw, err := io.ReadAll(io.LimitReader(in, limit+1))
	var config option.OutboundTLSOptions
	if err != nil || flags.NArg() != 0 || *subject <= 0 || *subject > 10_000_000 || len(raw) > limit ||
		jsonv2.Unmarshal(raw, &config, jsonv2.RejectUnknownMembers(true)) != nil || !config.Enabled {
		return hybrid.ErrInvalid
	}
	o := hybrid.Observation{Subject: int32(*subject), ObservedMS: *at, Transport: *transport, Group: "unspecified"}
	if config.Reality != nil && config.Reality.Enabled {
		switch config.Reality.KeyShare {
		case "hybrid":
			o.Group = "X25519MLKEM768"
		case "classical":
			o.Group = "X25519"
		case "", "auto":
		default:
			return hybrid.ErrInvalid
		}
	} else if len(config.CurvePreferences) == 1 {
		o.Group = hybrid.GroupName(tls.CurveID(config.CurvePreferences[0]))
	}
	if o.Validate() != nil {
		return hybrid.ErrInvalid
	}
	return json.NewEncoder(out).Encode(o)
}
