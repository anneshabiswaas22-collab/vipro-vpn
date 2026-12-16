package cmd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hiddify/hiddify-core/core/dedicated"
	"github.com/hiddify/hiddify-core/v2/hcore"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
)

func TestRegionalProject(t *testing.T) {
	core := &hcore.ServiceCheckReport{
		Done: true, Tag: "private-tag", Ip: "private-ip",
		Address: &hcore.ServiceCheckAddress{CountryCode: "DE", City: "private-city", Isp: "private-isp"},
		Results: []*hcore.ServiceCheckResult{
			{Status: hcore.ServiceStatus_SERVICE_STATUS_AVAILABLE, Id: "private-id", Detail: "private-detail", Steps: []*hcore.ServiceCheckStep{{Url: "private-url", Excerpt: "private-text"}}},
			{Status: hcore.ServiceStatus_SERVICE_STATUS_PARTIAL, Region: "US"},
			{Status: hcore.ServiceStatus_SERVICE_STATUS_BLOCKED},
			{Status: hcore.ServiceStatus_SERVICE_STATUS_FAILED},
			{Status: hcore.ServiceStatus_SERVICE_STATUS_UNKNOWN},
		},
	}
	raw, err := protojson.Marshal(core)
	require.NoError(t, err)
	var out bytes.Buffer
	cmd := regionalCommand()
	cmd.SetIn(bytes.NewReader(raw))
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"project", "--pool-state", "READY"})
	require.NoError(t, cmd.Execute())
	require.JSONEq(t, `{"version":"internal.core.v1","region":"DE","pool_state":"READY","observations":["AVAILABLE","PARTIAL","BLOCKED","FAILED","UNKNOWN"]}`, out.String())
	out.Reset()
	err = projectRegional(strings.NewReader(`{"done":true,"results":[{"status":1}]}`), &out, "OFFLINE")
	require.NoError(t, err)
	require.Contains(t, out.String(), `"region":"ZZ"`)
	for _, input := range []string{
		"malformed private data", `{"done":false}`, `{"done":true}`,
		`{"done":true,"results":[{"status":"SERVICE_STATUS_CHECKING"}]}`,
		`{"done":true,"results":[{"status":999}]}`,
		strings.Repeat("x", (2<<20)+1),
	} {
		out.Reset()
		require.ErrorIs(t, projectRegional(strings.NewReader(input), &out, "READY"), dedicated.ErrInvalid)
		require.Empty(t, out.String())
	}
}

func TestRegionalCommand(t *testing.T) {
	registered, _, err := mainCommand.Find([]string{"regional-health"})
	require.NoError(t, err)
	require.Equal(t, "regional-health", registered.Name())
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	require.Error(t, serveRegional(ctx, dir, "127.0.0.1:0", "", io.Discard))
	token := strings.Repeat("5", 64)
	config := fmt.Sprintf(`[{"tenant":"local","writer_sha256":"%x"}]`, sha256.Sum256([]byte(token)))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "access.json"), []byte(config), 0600))
	for _, addr := range []string{"localhost:0", "[::]:0", "0.0.0.0:0", "[::1%lo]:0"} {
		require.Error(t, serveRegional(ctx, dir, addr, "", io.Discard))
	}
	r, w := io.Pipe()
	defer r.Close()
	cmd := regionalCommand()
	cmd.SetErr(w)
	cmd.SetArgs([]string{"--state-dir", dir, "--listen", "127.0.0.1:0"})
	finished := make(chan error, 1)
	go func() {
		finished <- cmd.ExecuteContext(ctx)
		w.Close()
	}()
	line, err := bufio.NewReader(r).ReadString('\n')
	require.NoError(t, err)
	address := strings.TrimSpace(strings.TrimPrefix(line, "Regional health listening on "))
	require.True(t, strings.HasPrefix(address, "127.0.0.1:"))
	req, err := http.NewRequestWithContext(ctx, "GET", "http://"+address+dedicated.Path+"/schema", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, 200, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Contains(t, string(body), dedicated.Version)
	cancel()
	select {
	case err := <-finished:
		require.NoError(t, err)
	case <-time.After(6 * time.Second):
		t.Fatal("command did not exit")
	}
}
