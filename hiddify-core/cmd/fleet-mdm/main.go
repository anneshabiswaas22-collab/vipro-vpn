// Command fleet-mdm is an opt-in local controller for managed VPN services.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/hiddify/hiddify-core/core/fleet"
	"github.com/hiddify/hiddify-core/core/fleet/policy"
)

func main() {
	if err := dispatch(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func dispatch(args []string, in io.Reader, out io.Writer) error {
	if len(args) == 1 && args[0] == "hook-v1" {
		return fleet.RunWorker(in, out)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx, args)
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: fleet-mdm init|serve|fetch [flags]")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	dir := fs.String("dir", "fleet", "private configuration directory")
	address := fs.String("address", "127.0.0.1:17908", "numeric loopback address:port")
	switch args[0] {
	case "init":
		tenant := fs.String("tenant", "local", "tenant ID")
		device := fs.String("device", "desktop", "device ID")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return initDir(*dir, *tenant, *device)
	case "serve":
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return serve(ctx, *dir, *address)
	case "fetch":
		pin := fs.String("enrollment", "", "tenant/device/revision/public-key-hex")
		output := fs.String("out", policy.FileName, "destination policy file")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		token, err := os.ReadFile(filepath.Join(*dir, "device.token"))
		if err != nil {
			return err
		}
		client, err := fleet.NewClient(*address, strings.TrimSpace(string(token)))
		if err != nil {
			return err
		}
		data, err := client.Fetch(ctx, *pin)
		if err != nil {
			return err
		}
		return install(*output, data)
	default:
		return errors.New("unknown fleet-mdm command")
	}
}

func initDir(dir, tenant, device string) error {
	if !policy.ValidID(tenant) || !policy.ValidID(device) {
		return errors.New("invalid tenant or device ID")
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	admin, reader := rand.Text()+rand.Text(), rand.Text()+rand.Text()
	hash := func(token string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(token))) }
	config := fleet.Config{Tenants: []fleet.Tenant{{
		ID: tenant, AdminSHA256: hash(admin), SigningSeed: key.Seed(),
		Devices: []fleet.Device{{ID: device, TokenSHA256: hash(reader)}},
	}}}
	body, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	for name, data := range map[string][]byte{
		"config.json": body, "admin.token": []byte(admin), "device.token": []byte(reader),
		"public.key": []byte(fmt.Sprintf("%x", pub)),
		".gitignore": []byte("*\n"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			return err
		}
	}
	return nil
}

func install(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".fleet-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

func serve(ctx context.Context, dir, address string) error {
	if !fleet.Loopback(address) {
		return errors.New("fleet requires a numeric loopback address")
	}
	f, err := os.Open(filepath.Join(dir, "config.json"))
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return errors.New("fleet config must be a private file (0600)")
	}
	const maxConfig = 4 << 20
	data, err := io.ReadAll(io.LimitReader(f, maxConfig+1))
	var cfg fleet.Config
	if err != nil || len(data) > maxConfig || policy.Decode(data, &cfg) != nil {
		return errors.New("invalid fleet config")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	service, err := fleet.Open(filepath.Join(dir, "state.db"), cfg, fleet.ProcessHook(exe))
	if err != nil {
		return err
	}
	defer service.Close()
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: service, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192}
	finished := make(chan error, 1)
	go func() { finished <- server.Serve(listener) }()
	select {
	case err := <-finished:
		return err
	case <-ctx.Done():
		deadline, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		return server.Shutdown(deadline)
	}
}
