package hcore

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/stretchr/testify/require"
)

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	require.NoError(t, ln.Close())
	return port
}

func hotReloadSettings(t *testing.T, mixedPort int, logLevel string) string {
	t.Helper()
	return fmt.Sprintf(`{"enable-tun":false,"set-system-proxy":false,"mixed-port":%d,"log-level":%q,"chain-status":"off"}`, mixedPort, logLevel)
}

func setupOperationTest(t *testing.T) (int, string) {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "data"), 0o755))
	require.NoError(t, Setup(&SetupRequest{BasePath: dir, WorkingDir: dir, TempDir: dir, Mode: SetupMode_OLD}, nil))
	mixedPort := freeTCPPort(t)
	_, err := ChangeHiddifySettings(&ChangeHiddifySettingsRequest{
		HiddifySettingsJson: hotReloadSettings(t, mixedPort, "warn"),
	}, false)
	require.NoError(t, err)
	t.Cleanup(func() { Stop() })
	return mixedPort, dir
}

func socks(tag string, port int) string {
	return fmt.Sprintf(`{"type":"socks","tag":%q,"server":"127.0.0.1","server_port":%d}`, tag, port)
}

func profile(outbounds ...string) string {
	return `{"outbounds":[` + strings.Join(outbounds, ",") + `]}`
}

func startedService() bool {
	return static.startedService.Load() != nil
}

func listening(port int) bool {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 500*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func runningOutbound(t *testing.T, prefix string) adapter.Outbound {
	t.Helper()
	box := static.Box()
	require.NotNil(t, box, "core box is not running")
	for _, out := range box.Outbound().Outbounds() {
		if out.Tag() == prefix || strings.HasPrefix(out.Tag(), prefix+" ") || strings.HasPrefix(out.Tag(), prefix+"§") {
			return out
		}
	}
	t.Fatalf("running outbound %q not found", prefix)
	return nil
}
