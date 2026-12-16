package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hiddify/hiddify-core/core/fleet"
	"github.com/hiddify/hiddify-core/core/fleet/policy"
)

func TestLocalRollout(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dir := filepath.Join(t.TempDir(), "private")
	if err := dispatch([]string{"init", "-dir", dir}, nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"admin.token", "device.token", "config.json"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || info.Mode().Perm()&0077 != 0 {
			t.Fatal("unexpected permissions", name, err)
		}
	}
	read := func(name string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	pin := "local/desktop/1/" + read("public.key")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	done := make(chan error, 1)
	go func() { done <- run(ctx, []string{"serve", "-dir", dir, "-address", addr}) }()
	client, err := fleet.NewClient(addr, read("admin.token"))
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	var j fleet.Job
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			t.Fatal("service ended", err)
		default:
		}
		j, err = client.Submit(ctx, "desktop-1", policy.Request{Version: policy.Version, DeviceID: "desktop", Revision: 1, KillSwitch: true, Mode: "vpn"})
		if err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	for j.Status != "degraded" && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
		j, err = client.Job(ctx, j.ID)
		if err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(dir, policy.FileName)
	fetch := func(pin string) error {
		return run(ctx, []string{"fetch", "-dir", dir, "-address", addr, "-out", file, "-enrollment", pin})
	}
	if err := fetch(pin); err != nil {
		t.Fatal(err)
	}
	before := read(policy.FileName)
	verified, err := policy.Verify([]byte(before), pin)
	if err != nil || !verified.Degraded || !verified.KillSwitch || verified.AllowLAN {
		t.Fatal("bad fallback", err)
	}
	if err := fetch(strings.Replace(pin, "/1/", "/2/", 1)); err == nil || read(policy.FileName) != before {
		t.Fatal("overwrote previous document")
	}
	if err := run(ctx, []string{"init", "-dir", dir}); err == nil {
		t.Fatal("existing configuration overwritten")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestRefuseInvalidSetup(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{nil, {"bad"}, {"init", "-tenant", "bad/id"}, {"serve", "-address", "0.0.0.0:1234"}, {"serve", "-dir", dir}, {"fetch", "-dir", dir}, {"serve", "-invalid"}, {"init", "-invalid"}, {"fetch", "-invalid"}} {
		if err := run(t.Context(), args); err == nil {
			t.Fatal("accepted", args)
		}
	}
	conf := filepath.Join(dir, "config.json")
	if err := os.WriteFile(conf, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0644, 0600} {
		if err := os.Chmod(conf, mode); err != nil {
			t.Fatal(err)
		}
		if err := serve(t.Context(), dir, "127.0.0.1:0"); err == nil {
			t.Fatal("invalid config")
		}
	}
	if err := os.WriteFile(conf, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := serve(t.Context(), dir, "127.0.0.1:0"); err == nil {
		t.Fatal("invalid JSON")
	}
	if err := install(filepath.Join(dir, "missing", "doc"), nil); err == nil {
		t.Fatal("missing directory")
	}
}

func TestDispatchWorker(t *testing.T) {
	mod, err := fleet.HookModule([]byte{0x41, 2})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := dispatch([]string{"hook-v1"}, bytes.NewReader(append([]byte{0, 1}, mod...)), &out); err != nil || !bytes.Equal(out.Bytes(), []byte{2}) {
		t.Fatalf("v1 worker %v %v", out.Bytes(), err)
	}
}
