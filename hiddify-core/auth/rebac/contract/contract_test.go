package contract

import (
	"crypto/sha256"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"
)

func TestCoreTrustsOnlyEnrolledServerAndOneTicket(t *testing.T) {
	for _, name := range []string{"VIPRO_REBAC_TENANT", "VIPRO_REBAC_PORT", "VIPRO_REBAC_CERT_FILE", "VIPRO_REBAC_TOKEN_FILE"} {
		t.Setenv(name, "")
		require.NoError(t, os.Unsetenv(name))
	}
	ctx := t.Context()
	require.True(t, AllowServiceCheck(ctx, "proxy"))
	withTicket := metadata.NewIncomingContext(ctx, metadata.Pairs(TicketHeader, "one"))
	require.False(t, AllowServiceCheck(withTicket, "proxy"))
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != Path+"/consume" || r.Header.Get("X-Vipro-Tenant") != "acme" ||
			r.Header.Get("X-Vipro-Tag-SHA256") != fmt.Sprintf("%x", sha256.Sum256([]byte("proxy"))) ||
			r.Header.Get("Authorization") != "Bearer one" {
			t.Error("unexpected consume request")
			w.WriteHeader(403)
			return
		}
		w.WriteHeader(204)
	}))
	defer server.Close()
	t.Setenv("VIPRO_REBAC_TENANT", "acme")
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	require.NoError(t, err)
	t.Setenv("VIPRO_REBAC_PORT", port)
	file := filepath.Join(t.TempDir(), "access.crt")
	t.Setenv("VIPRO_REBAC_CERT_FILE", file)
	require.False(t, AllowServiceCheck(withTicket, "proxy"))
	require.NoError(t, os.WriteFile(file, []byte("not a certificate"), 0600))
	require.False(t, AllowServiceCheck(withTicket, "proxy"))
	require.NoError(t, os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600))
	require.False(t, AllowServiceCheck(metadata.NewIncomingContext(ctx, metadata.Pairs(TicketHeader, "one", TicketHeader, "two")), "proxy"))
	require.True(t, AllowServiceCheck(withTicket, "proxy"))
	server.Close()
	require.False(t, AllowServiceCheck(withTicket, "proxy"))
}
