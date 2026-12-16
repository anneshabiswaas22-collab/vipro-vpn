//go:build with_wireguard

package mesh_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"testing"
	"time"

	mesh "github.com/hiddify/hiddify-core/core/multi-protocol"
	"github.com/stretchr/testify/require"
)

// Use documentation addresses and synthetic keys. The executor validates
// both layers with sing-box without bringing a network interface up.
func fixtureExecutor() mesh.Executor {
	key := func(value byte) string {
		return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{value}, 32))
	}
	profiles := map[string]json.RawMessage{
		"local": json.RawMessage(fmt.Sprintf(`{"type":"wireguard","address":["192.0.2.1/32"],
			"private_key":%q,"peers":[{"address":"192.0.2.2","port":51820,
			"public_key":%q,"allowed_ips":["0.0.0.0/0"]}]}`, key(1), key(2))),
		"remote": json.RawMessage(`{"type":"vless","server":"192.0.2.3","server_port":443,
			"uuid":"b0dcf543-702b-4998-88ab-63dcbc393d4f"}`),
	}
	return mesh.NewExecutor(func(tenant, profile string) (json.RawMessage, error) {
		if tenant != "alpha" || profiles[profile] == nil {
			return nil, mesh.ErrNotFound
		}
		return profiles[profile], nil
	})
}

func submitAndFollow(t testing.TB, h http.Handler, key string) mesh.Job {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	response := callAPI(ctx, h, http.MethodPost, apiPath, "alpha", key, meshInput)
	require.Equal(t, http.StatusAccepted, response.Code, response.Body.String())
	location := response.Header().Get("Location")
	events := callAPI(ctx, h, http.MethodGet, location+"/events", "alpha", "", "")
	require.Equal(t, http.StatusOK, events.Code)
	var last mesh.Job
	for line := range bytes.Lines(events.Body.Bytes()) {
		data, ok := bytes.CutPrefix(line, []byte("data:"))
		if !ok {
			continue
		}
		var event mesh.Job
		require.NoError(t, json.Unmarshal(data, &event))
		require.Equal(t, last.Sequence+1, event.Sequence)
		require.NotEqual(t, last.AuditChecksum, event.AuditChecksum)
		require.Equal(t, apiPath+"/"+event.ID, location)
		last = event
	}
	require.Equal(t, "succeeded", last.Status)
	return last
}

func TestMixedProtocolControlPlane(t *testing.T) {
	h := controlPlane(t, fixtureExecutor())
	first := submitAndFollow(t, h, "one")
	replayed := submitAndFollow(t, h, "one")
	require.Equal(t, first, replayed)
	other := callAPI(t.Context(), h, http.MethodPost, apiPath, "bravo", "one", meshInput)
	require.Equal(t, http.StatusAccepted, other.Code)
	var job mesh.Job
	require.NoError(t, json.Unmarshal(other.Body.Bytes(), &job))
	require.NotEmpty(t, job.ID)
	require.NotEqual(t, first.ID, job.ID)
}

// Measure end-to-end handler latency on unique jobs, including durable writes,
// both protocol validators and the SSE result, without TCP or TLS overhead.
func BenchmarkMeshControlPlane(b *testing.B) {
	h := controlPlane(b, fixtureExecutor())
	var elapsed []time.Duration
	b.ReportAllocs()
	for b.Loop() {
		start := time.Now()
		submitAndFollow(b, h, strconv.Itoa(len(elapsed)))
		elapsed = append(elapsed, time.Since(start))
	}
	slices.Sort(elapsed)
	b.ReportMetric(float64(elapsed[(95*len(elapsed)-1)/100])/float64(time.Millisecond), "ms/p95")
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "jobs/s")
}
