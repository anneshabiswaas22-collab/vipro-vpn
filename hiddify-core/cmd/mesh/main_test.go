package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	mesh "github.com/hiddify/hiddify-core/core/multi-protocol"
	"github.com/stretchr/testify/require"
)

func TestCommandStartup(t *testing.T) {
	dir := configDir(t, "{}")
	require.ErrorIs(t, run(t.Context(), []string{"-help"}), flag.ErrHelp)
	require.Error(t, run(t.Context(), nil))
	require.Error(t, run(t.Context(), []string{"-dir", dir, "-listen", ":0"}))
	require.ErrorContains(t, run(t.Context(), []string{"-dir", dir, "-listen", "127.0.0.1:0"}), "tenants.json")
}

func TestLoopbackOnly(t *testing.T) {
	for _, address := range []string{":0", "localhost:0", "0.0.0.0:0", "[::]:0", "[::1%zone]:0", "192.0.2.1:0"} {
		if listener, err := listen(address); err == nil {
			listener.Close()
			t.Errorf("accepted %q", address)
		}
	}
}

func TestLocalAPI(t *testing.T) {
	token := strings.Repeat("a", 64)
	secret := uuid.NewString()
	profile := fmt.Sprintf(`{"type":"vless","server":"relay.example","server_port":443,"uuid":%q}`, secret)
	dir := configDir(t, fmt.Sprintf(`{"one":%s}`, tenantEntry(token, profile)))
	listener, err := listen("127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, dir, listener) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(6 * time.Second):
			t.Error("shutdown did not complete")
		}
	})

	client := http.Client{Timeout: 5 * time.Second}
	base := "http://" + listener.Addr().String()
	call := func(method, path, auth, body string, status int) (http.Header, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, base+path, strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Authorization", auth)
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Idempotency-Key", "local-test-001")
		}
		res, err := client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		require.Equal(t, status, res.StatusCode)
		require.NotContains(t, string(data), secret)
		require.NotContains(t, string(data), token)
		return res.Header, string(data)
	}
	const body = `{"version":"internal.core.v1","nodes":[{"id":"a","protocol":"vless","profile":"shared"}]}`
	auth := "Bearer " + token
	call(http.MethodPost, mesh.Path, "", body, http.StatusUnauthorized)
	headers, _ := call(http.MethodPost, mesh.Path, auth, body, http.StatusAccepted)
	_, events := call(http.MethodGet, headers.Get("Location")+"/events", auth, "", http.StatusOK)
	require.Contains(t, events, mesh.EventName)
	require.Contains(t, events, "succeeded")
}
