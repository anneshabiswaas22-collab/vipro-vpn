package cmd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	meter "github.com/hiddify/hiddify-core/core/per-tenant"
	"github.com/hiddify/hiddify-core/v2/hcore"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/encoding/protojson"
)

func TestMeterProjection(t *testing.T) {
	core := &hcore.SystemInfo{Uplink: 12, Downlink: 9, UplinkTotal: 100, DownlinkTotal: 400, CurrentProfile: "private", CurrentOutbound: "private"}
	data, err := protojson.Marshal(core)
	require.NoError(t, err)
	cmd := tenantMeterCommand()
	var out bytes.Buffer
	cmd.SetIn(bytes.NewReader(data))
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"project", "--pool-state", "READY", "--session", "7", "--observed-at-ms", "123", "--abuse-total", "2"})
	require.NoError(t, cmd.Execute())
	require.JSONEq(t, `{"version":"internal.core.v1","session":7,"observed_at_ms":123,"upload_total":100,"download_total":400,"abuse_total":2,"pool_state":"READY"}`, out.String())
	for _, bad := range []string{`{}`, `{"uplinkTotal":0}`, `{"downlinkTotal":0,"uplinkTotal":-1}`, "invalid private input", strings.Repeat("x", 65537)} {
		out.Reset()
		err = projectMeter(strings.NewReader(bad), &out, meter.Sample{Session: 1, ObservedAt: 2, Pool: "READY"})
		require.Error(t, err)
		require.Empty(t, out.String())
	}
	require.Error(t, projectMeter(bytes.NewReader(data), io.Discard, meter.Sample{}))
}

func TestMeterServerHTTPAndGRPC(t *testing.T) {
	root, _, err := mainCommand.Find([]string{"tenant-meter"})
	require.NoError(t, err)
	require.Equal(t, "tenant-meter", root.Name())
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	require.Error(t, runTenantMeter(ctx, dir, "127.0.0.1:0", io.Discard))
	public, private, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	admin, reporter := strings.Repeat("a", 64), strings.Repeat("b", 64)
	catalog := fmt.Sprintf(`[{"tenant":"one","policy_public_key":"%x","audit_key":"%x","admin_sha256":"%x","reporter_sha256":"%x"}]`,
		[]byte(public), sha256.Sum256([]byte("audit")), sha256.Sum256([]byte(admin)), sha256.Sum256([]byte(reporter)))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "access.json"), []byte(catalog), 0600))
	for _, address := range []string{"0.0.0.0:0", "[::]:123", "localhost:0"} {
		require.Error(t, runTenantMeter(ctx, dir, address, io.Discard))
	}
	r, w := io.Pipe()
	defer r.Close()
	done := make(chan error, 1)
	command := tenantMeterCommand()
	command.SetArgs([]string{"--state-dir", dir, "--listen", "127.0.0.1:0"})
	command.SetErr(w)
	go func() { done <- command.ExecuteContext(ctx); w.Close() }()
	line, err := bufio.NewReader(r).ReadString('\n')
	require.NoError(t, err)
	addr := strings.TrimSpace(strings.TrimPrefix(line, "Tenant meter listening on "))
	require.True(t, strings.HasPrefix(addr, "127.0.0.1:"))
	post := func(path, token, key string, body any) {
		t.Helper()
		raw, err := json.Marshal(body)
		require.NoError(t, err)
		req, err := http.NewRequestWithContext(ctx, "POST", "http://"+addr+meter.Path+path, bytes.NewReader(raw))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Idempotency-Key", key)
		if path == "/policy" {
			req.Header.Set("X-Policy-SHA256", fmt.Sprintf("%x", sha256.Sum256(raw)))
			req.Header.Set("X-Policy-Signature", hex.EncodeToString(ed25519.Sign(private, meter.SignatureMessage(raw))))
		}
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, 201, resp.StatusCode)
	}
	now := time.Now().UnixMilli()
	post("/policy", admin, "policy", meter.Policy{Version: meter.Version, Tenant: "one", Revision: 1,
		ValidFrom: now - 1000, Expires: now + 60000, MaxAge: 30000, Root: "allow", Rules: []meter.Rule{
			{ID: "bytes", Op: "bytes_below", Limit: 1000}, {ID: "abuse", Op: "abuse_below", Limit: 2},
			{ID: "allow", Op: "all", Inputs: []string{"bytes", "abuse"}},
		}})
	sample := meter.Sample{Version: meter.Version, Session: 1, ObservedAt: now - 1, Upload: 200, Download: 300, Pool: "READY"}
	post("", reporter, "one", sample)
	cc, err := grpc.NewClient("passthrough:///"+addr, grpc.WithNoProxy(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer cc.Close()
	auth := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+reporter)
	allowed, err := meter.Check(auth, cc, 500)
	require.NoError(t, err)
	require.True(t, allowed)
	allowed, err = meter.Check(auth, cc, 501)
	require.NoError(t, err)
	require.False(t, allowed)
	sample.ObservedAt = now
	sample.Abuse = 2
	post("", reporter, "two", sample)
	allowed, err = meter.Check(auth, cc, 1)
	require.NoError(t, err)
	require.False(t, allowed)
	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(6 * time.Second):
		t.Fatal("shutdown timed out")
	}
}
