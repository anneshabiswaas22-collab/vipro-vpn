package rebac

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/hiddify/hiddify-core/auth/rebac/contract"
	"github.com/hiddify/hiddify-core/telemetry/otel"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func report(h http.Handler, token, tenant string) int {
	body, _ := json.Marshal(map[string]string{"version": otel.Version, "tenant_id": tenant, "operation": "core.start", "outcome": "ok", "duration_us": "1"})
	r := httptest.NewRequest(http.MethodPost, otel.Path, bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

func TestTelemetryRequiresFreshManage(t *testing.T) {
	a, owner, sign := setupRemote(t)
	token := sign("acme", "desktop-user", "vipro", time.Now().Add(time.Hour).Unix())
	j, err := openJournal(filepath.Join(t.TempDir(), "journal"), "", "acme")
	require.NoError(t, err)
	defer j.db.Close()
	h := otel.New(otel.Config{LocalOnly: true}, j.db, http.DefaultClient, a.authorizeTelemetry)
	require.Equal(t, 401, report(h, "wrong", "acme"))
	require.Equal(t, 403, report(h, token, "other"))
	require.Empty(t, owner.seen())
	require.Equal(t, 202, report(h, token, "acme"))
	require.Empty(t, a.tickets)
	call := owner.seen()[0]
	require.Equal(t, "manage", call.Permission)
	require.Equal(t, "acme", call.Resource.ObjectId)
	require.True(t, call.Consistency.GetFullyConsistent())
	ask(t, a, query(contract.Read), token, 200)
	owner.set(0, status.Error(codes.Unavailable, "outage"))
	require.Equal(t, 503, report(h, token, "acme"))
}

func TestTelemetryLocalPermissions(t *testing.T) {
	c, token := local("reader")
	c.R07 = &otel.Config{}
	require.False(t, c.valid())
	c.R07.LocalOnly = true
	require.True(t, c.valid())
	j, err := openJournal(filepath.Join(t.TempDir(), "journal"), "", "acme")
	require.NoError(t, err)
	defer j.db.Close()
	h := otel.New(*c.R07, j.db, http.DefaultClient, newAdapter(c).authorizeTelemetry)
	require.Equal(t, 403, report(h, token, "acme"))
	c.Local.Role = "operator"
	require.Equal(t, 202, report(h, token, "acme"))
}

func FuzzTelemetryTenant(f *testing.F) {
	f.Add("acme", true, true)
	f.Add("another", true, true)
	f.Add("acme", true, false)
	f.Add("acme", false, true)
	f.Fuzz(func(t *testing.T, tenant string, valid, operator bool) {
		c, token := local("operator")
		if !valid {
			token = "invalid"
		}
		if !operator {
			c.Local.Role = "reader"
		}
		a := newAdapter(c)
		r := httptest.NewRequest(http.MethodPost, otel.Path, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		status, _ := a.authorizeTelemetry(r, tenant)
		if (status == 200) != (valid && operator && tenant == "acme") || len(a.tickets) != 0 {
			t.Fatal("incorrect telemetry permission")
		}
	})
}
