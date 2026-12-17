package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	hybrid "github.com/hiddify/hiddify-core/core/post-quantum"
	"github.com/stretchr/testify/require"
)

func TestProjectOnlyEmitsConfiguredMetadata(t *testing.T) {
	args := []string{"project", "--subject", "42", "--observed-ms", "123", "--transport", "tcp"}
	for _, tc := range []struct{ options, group string }{
		{`"server_name":"private.example","curve_preferences":["X25519MLKEM768"]`, "X25519MLKEM768"},
		{`"curve_preferences":["X25519","X25519MLKEM768"]`, "unspecified"},
		{`"reality":{"enabled":true,"key_share":"hybrid","public_key":"redact"}`, "X25519MLKEM768"},
		{`"reality":{"enabled":true,"key_share":"classical"}`, "X25519"},
		{`"reality":{"enabled":true,"key_share":"auto"}`, "unspecified"},
	} {
		raw := `{"enabled":true,` + tc.options + `}`
		var out bytes.Buffer
		require.NoError(t, run(t.Context(), args, strings.NewReader(raw), &out))
		require.JSONEq(t, fmt.Sprintf(`{"subject":42,"observed_ms":123,"transport":"tcp","group":%q}`, tc.group), out.String())
	}
}

func TestInvalidProjectionDoesNotEchoInput(t *testing.T) {
	for _, raw := range []string{
		`{"enabled":false}`, `{"enabled":true,"enabled":false}`,
		`{"enabled":true,"unknown":"private"}`, `{"enabled":true}{}`,
		`{"enabled":true,"reality":{"enabled":true,"key_share":"private"}}`,
		`{"enabled":true}` + strings.Repeat(" ", 256<<10),
	} {
		var out bytes.Buffer
		args := []string{"project", "--subject", "1", "--observed-ms", "2", "--transport", "quic"}
		require.ErrorIs(t, run(t.Context(), args, strings.NewReader(raw), &out), hybrid.ErrInvalid)
		require.Empty(t, out.Bytes())
	}
}

func TestCommandBoundaries(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, args := range [][]string{
		{"--listen", "0.0.0.0:8081"}, {"--listen", "example.org:443"}, {"--listen", "[::1%local]:0"},
		{"--state-dir", t.TempDir()}, {"--unexpected"}, {"project", "--unexpected"},
		{"project", "--subject", "1"}, {"project", "--subject", "10000001"},
	} {
		require.Error(t, run(ctx, args, strings.NewReader(`{"enabled":true}`), io.Discard))
	}
	// With valid input and no certificate the CLI must fail closed.
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	require.NoError(t, os.Mkdir(filepath.Join(dir, "demo"), 0700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "demo", "example.ndjson"), nil, 0600))
	catalog := fmt.Sprintf(`[{"tenant":"demo","cursor_key":%q,"sources":[{"name":"example","kind":"configured"}],
		"readers":[{"token_sha256":%q,"expires_ms":1}]}]`, strings.Repeat("a", 64), strings.Repeat("b", 64))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "access.json"), []byte(catalog), 0600))
	require.ErrorContains(t, run(ctx, []string{"--listen", "127.0.0.1:0", "--state-dir", dir}, nil, io.Discard), "server.key")
}
