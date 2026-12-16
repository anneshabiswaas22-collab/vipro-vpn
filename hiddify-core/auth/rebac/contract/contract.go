// Package contract contains only the local wire format and the service-check
// enforcement point. The mobile core does not link the Authzed or OIDC SDKs.
package contract

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"google.golang.org/grpc/metadata"
)

const (
	Path         = "/api/v2/vipro_vpn/r22-authzed-rebac-tenant-isolation"
	Version      = "contracts.auth.rebac.grpc.v1"
	TicketHeader = "x-vipro-ticket"
	Read         = "view_health"
	Run          = "run_checks"
	Timeout      = 5 * time.Second
	Connect      = 1500 * time.Millisecond
)

// AllowServiceCheck must run before selecting a proxy or starting any probes.
// An incomplete enrollment or a managed request sent to an unenrolled core
// is an error. No client-provided tenant or socket is trusted.
func AllowServiceCheck(ctx context.Context, tag string) bool {
	tenant, hasTenant := os.LookupEnv("VIPRO_REBAC_TENANT")
	port, hasPort := os.LookupEnv("VIPRO_REBAC_PORT")
	cert, hasCert := os.LookupEnv("VIPRO_REBAC_CERT_FILE")
	_, hasToken := os.LookupEnv("VIPRO_REBAC_TOKEN_FILE")
	tickets := metadata.ValueFromIncomingContext(ctx, TicketHeader)
	if !hasTenant && !hasPort && !hasCert && !hasToken && len(tickets) == 0 {
		return true
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if tenant == "" || err != nil || n == 0 || !filepath.IsAbs(cert) || len(tickets) != 1 || tickets[0] == "" {
		return false
	}

	pem, err := os.ReadFile(cert)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://127.0.0.1:"+port+Path+"/consume", nil)
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+tickets[0])
	req.Header.Set("X-Vipro-Tenant", tenant)
	req.Header.Set("X-Vipro-Tag-SHA256", fmt.Sprintf("%x", sha256.Sum256([]byte(tag))))
	transport := &http.Transport{
		DisableKeepAlives: true, DialContext: (&net.Dialer{Timeout: Connect}).DialContext,
		TLSHandshakeTimeout: Connect, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}
	// RoundTrip never follows redirects with the ticket.
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusNoContent
}
