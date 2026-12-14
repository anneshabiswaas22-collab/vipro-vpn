package main

import (
	"context"
	"io"
	"net"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPrivateSetupAndShutdown(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "operator")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	args := []string{"--state-dir", dir, "--listen", addr}
	initArgs := append([]string{"init", "--resolver", "https://127.0.0.1:1/dns-query"}, args...)
	require.NoError(t, run(t.Context(), initArgs, io.Discard))
	require.Error(t, run(t.Context(), initArgs, io.Discard), "existing directory was overwritten")
	require.Error(t, run(t.Context(), args, io.Discard), "already bound")
	require.NoError(t, ln.Close())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.NoError(t, run(ctx, args, io.Discard))
}

func TestCommandValidation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "operator")
	for _, args := range [][]string{
		{}, {"--state-dir", dir}, {"init", "--state-dir", dir}, {"--help"},
		{"--state-dir", dir, "--listen", "0.0.0.0:80"},
		{"init", "--state-dir", dir, "--resolver", "http://127.0.0.1/dns-query"},
	} {
		require.Error(t, run(t.Context(), args, io.Discard))
	}
}
