package mesh_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	mesh "github.com/hiddify/hiddify-core/core/multi-protocol"
	"github.com/stretchr/testify/require"
)

const (
	apiPath   = "/api/v2/vipro_vpn/multi-protocol-sing-box-mesh-vless-wg"
	meshInput = `{"version":"internal.core.v1","nodes":[
		{"id":"exit","protocol":"vless","profile":"remote","depends_on":["entry"]},
		{"id":"entry","protocol":"wireguard","profile":"local"}
	]}`
)

func controlPlane(t testing.TB, execute mesh.Executor) http.Handler {
	t.Helper()
	s, err := mesh.NewService(t.TempDir(), execute)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	return mesh.NewHandler(s, func(r *http.Request) (string, bool) {
		tenant := r.Header.Get("X-Test-Tenant")
		return tenant, tenant != ""
	})
}

func callAPI(ctx context.Context, h http.Handler, method, path, tenant, key, payload string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(payload))
	r.Header.Set("X-Test-Tenant", tenant)
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", key)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestOfflineControlPlane(t *testing.T) {
	h := controlPlane(t, func(_ context.Context, tenant string, plan mesh.Plan) error {
		return mesh.ErrUnavailable
	})
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	start := time.Now()
	accepted := callAPI(ctx, h, http.MethodPost, apiPath, "alpha", "batch-one", meshInput)
	require.Equal(t, http.StatusAccepted, accepted.Code, accepted.Body.String())
	var job mesh.Job
	require.NoError(t, json.Unmarshal(accepted.Body.Bytes(), &job))
	require.NotEmpty(t, job.ID)
	path := apiPath + "/" + job.ID
	events := callAPI(ctx, h, http.MethodGet, path+"/events", "alpha", "", "")
	require.Equal(t, http.StatusOK, events.Code)
	require.Contains(t, events.Header().Get("Content-Type"), "text/event-stream")
	require.Contains(t, events.Body.String(), "com.aether.r28.multi_protocol_sing_box_mesh_vless_wg.v1")
	require.Less(t, time.Since(start), 500*time.Millisecond)

	result := callAPI(ctx, h, http.MethodGet, path, "alpha", "", "")
	require.Equal(t, http.StatusOK, result.Code)
	var final mesh.Job
	require.NoError(t, json.Unmarshal(result.Body.Bytes(), &final))
	require.Equal(t, job.ID, final.ID)
	require.Equal(t, "degraded", final.Status)
	require.True(t, final.DegradedFallbackUsed)
	require.NotEmpty(t, final.AuditChecksum)
	require.Contains(t, events.Body.String(), final.AuditChecksum)
	require.NotContains(t, events.Body.String(), "batch-one")
}

// Every probe uses a real job ID from a different tenant, and compares its
// response to a nonexistent job so the endpoint cannot act as an ID oracle.
func FuzzJobIsolation(f *testing.F) {
	h := controlPlane(f, func(context.Context, string, mesh.Plan) error { return nil })
	w := callAPI(f.Context(), h, http.MethodPost, apiPath, "alpha", "first-request", meshInput)
	require.Equal(f, http.StatusAccepted, w.Code)
	var own mesh.Job
	require.NoError(f, json.Unmarshal(w.Body.Bytes(), &own))
	require.NotEmpty(f, own.ID)
	for _, tenant := range []string{"bravo", "ALPHA", "alpha ", "alpha/main", "", "alpha\x00"} {
		f.Add(tenant)
	}
	f.Fuzz(func(t *testing.T, tenant string) {
		if tenant == "alpha" {
			t.Skip()
		}
		for _, suffix := range []string{"", "/events"} {
			path := apiPath + "/" + own.ID + suffix
			got := callAPI(t.Context(), h, http.MethodGet, path, tenant, "", "")
			missing := callAPI(t.Context(), h, http.MethodGet, apiPath+"/"+strings.Repeat("0", len(own.ID))+suffix, tenant, "", "")
			require.GreaterOrEqual(t, got.Code, 400)
			require.Equal(t, missing.Code, got.Code)
			require.NotContains(t, got.Body.String(), own.ID)
			require.NotContains(t, got.Body.String(), own.PlanDigest)
		}
	})
}
