package rebac

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hiddify/hiddify-core/ai/router"
	"github.com/hiddify/hiddify-core/auth/rebac/contract"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func authorizeTip(a *adapter, token, tenant string) int {
	body, _ := json.Marshal(map[string]string{"tenant_id": tenant, "version": router.Version, "transport": "https", "host_kind": "name", "private_parts": "present"})
	r := httptest.NewRequest("POST", router.Path, bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler := router.New(router.Config{OfflineOnly: true}, nil, a.authorizeImportTip, nil)
	handler.ServeHTTP(w, r)
	return w.Code
}

func TestTipRequiresFreshManagePermission(t *testing.T) {
	a, owner, sign := setupRemote(t)
	token := sign("acme", "desktop-user", "vipro", time.Now().Add(time.Hour).Unix())
	require.Equal(t, 401, authorizeTip(a, "invalid", "acme"))
	require.Equal(t, 403, authorizeTip(a, token, "another"))
	require.Empty(t, owner.seen())
	require.Equal(t, 200, authorizeTip(a, token, "acme"))
	require.Empty(t, a.tickets)
	call := owner.seen()[0]
	require.Equal(t, "manage", call.Permission)
	require.Equal(t, "acme", call.Resource.ObjectId)
	require.True(t, call.Consistency.GetFullyConsistent())
	ask(t, a, query(contract.Read), token, 200)
	owner.set(0, status.Error(codes.Unavailable, "unavailable"))
	require.Equal(t, 503, authorizeTip(a, token, "acme"))
	require.Empty(t, a.tickets)
}

func TestLocalTipRequiresOperator(t *testing.T) {
	c, token := local("reader")
	require.Equal(t, 403, authorizeTip(newAdapter(c), token, "acme"))
	c.Local.Role = "operator"
	require.Equal(t, 200, authorizeTip(newAdapter(c), token, "acme"))
	c.R38 = &router.Config{}
	require.False(t, c.valid())
	c.R38.OfflineOnly = true
	require.True(t, c.valid())
}
