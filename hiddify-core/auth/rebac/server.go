package rebac

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/hiddify/hiddify-core/ai/router"
	"github.com/hiddify/hiddify-core/auth/rebac/contract"
	"github.com/hiddify/hiddify-core/telemetry/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"golang.org/x/oauth2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/oauth"
)

type Config struct {
	R07         *otel.Config   `json:"r07,omitempty"`
	R38         *router.Config `json:"r38,omitempty"`
	Port        uint16         `json:"port"`
	Tenant      string         `json:"tenant_id"`
	Local       *LocalConfig   `json:"local"`
	R22         *R22Config     `json:"r22"`
	EventsURL   string         `json:"events_url"`
	EventsToken string         `json:"events_token"`
	TracesURL   string         `json:"traces_url"`
}

type LocalConfig struct {
	TokenSHA256 string `json:"token_sha256"`
	Role        string `json:"role"`
}

type R22Config struct {
	Issuer    string `json:"issuer"`
	Audience  string `json:"audience"`
	JWKS      string `json:"jwks_url"`
	Subject   string `json:"subject"`
	UserID    string `json:"user_id"`
	Endpoint  string `json:"endpoint"`
	Token     string `json:"token"`
	HealthURL string `json:"health_url"`
}

var objectID = regexp.MustCompile("^[A-Za-z0-9_-]{1,128}$")

func secureURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

func (c Config) valid() bool {
	if (c.R07 != nil && !c.R07.Valid()) || (c.R38 != nil && !c.R38.Valid()) || c.Port == 0 || !objectID.MatchString(c.Tenant) || (c.Local == nil) == (c.R22 == nil) ||
		(c.EventsURL != "") != (c.EventsToken != "") || (c.EventsURL != "" && !secureURL(c.EventsURL)) ||
		(c.TracesURL != "" && !secureURL(c.TracesURL)) {
		return false
	}
	if l := c.Local; l != nil {
		return digestPattern.MatchString(l.TokenSHA256) && (l.Role == "reader" || l.Role == "operator")
	}
	r := c.R22
	host, port, err := net.SplitHostPort(r.Endpoint)
	return err == nil && host != "" && port != "" && objectID.MatchString(r.UserID) && r.Subject != "" && r.Token != "" &&
		secureURL(r.Issuer) && r.Audience != "" && secureURL(r.JWKS) && secureURL(r.HealthURL)
}

func httpClient() *http.Client {
	return &http.Client{
		Timeout: contract.Timeout,
		Transport: &http.Transport{
			DialContext:         (&net.Dialer{Timeout: contract.Connect}).DialContext,
			TLSHandshakeTimeout: contract.Connect,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (a *adapter) connect(ctx context.Context, h *http.Client) (*grpc.ClientConn, error) {
	r := a.config.R22
	keys := oidc.NewRemoteKeySet(oidc.ClientContext(ctx, h), r.JWKS)
	a.verifier = oidc.NewVerifier(r.Issuer, keys, &oidc.Config{ClientID: r.Audience, SupportedSigningAlgs: []string{oidc.RS256}})
	a.healthy = func(ctx context.Context) bool {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.HealthURL, nil)
		if err != nil {
			return false
		}
		resp, err := h.Do(req)
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}
	conn, err := grpc.NewClient("dns:///"+r.Endpoint, grpc.WithDisableRetry(),
		grpc.WithContextDialer(func(ctx context.Context, address string) (net.Conn, error) {
			return (&net.Dialer{Timeout: contract.Connect}).DialContext(ctx, "tcp", address)
		}),
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12})),
		grpc.WithPerRPCCredentials(oauth.NewOauthAccess(&oauth2.Token{AccessToken: r.Token})))
	if err != nil {
		return nil, err
	}
	a.client = v1.NewPermissionsServiceClient(conn)
	return conn, nil
}

func traceHandler(provider *sdktrace.TracerProvider, next http.Handler) http.Handler {
	tracer := provider.Tracer("vipro-vpn/auth/rebac")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := "vipro.rebac.check"
		if r.URL.Path == router.Path {
			name = router.Event
		}
		ctx, span := tracer.Start(r.Context(), name)
		defer span.End()
		next.ServeHTTP(w, r.WithContext(ctx))
		span.SetAttributes(attribute.Bool("vipro.ticket_consume", r.URL.Path == contract.Path+"/consume"))
	})
}

// An inference can incur cost. Require the same fresh manage permission as
// an active operation, without minting a service-check ticket.
func (a *adapter) authorizeImportTip(r *http.Request, tenant string) (int, string) {
	var d decision
	status := a.authorize(r.Context(), request{Tenant: tenant, Action: "explain_import"}, bearer(r), &d)
	return status, d.Code
}

func (a *adapter) authorizeTelemetry(r *http.Request, tenant string) (int, string) {
	var d decision
	status := a.authorize(r.Context(), request{Tenant: tenant, Action: "report_telemetry"}, bearer(r), &d)
	return status, d.Code
}

// Serve runs one enrollment in a private, operator-controlled directory.
// Do not silently replace an existing listener or infer a different mode.
func Serve(ctx context.Context, dir string) error {
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("private enrollment directory required")
	}
	file, err := os.Open(filepath.Join(dir, "config.json"))
	if err != nil {
		return err
	}
	defer file.Close()
	var c Config
	dec := json.NewDecoder(file)
	dec.DisallowUnknownFields()
	if dec.Decode(&c) != nil || dec.Decode(new(any)) != io.EOF || !c.valid() {
		return errors.New("invalid tenant access configuration")
	}

	h := httpClient()
	defer h.CloseIdleConnections()
	a := newAdapter(c)
	if c.R22 != nil {
		conn, err := a.connect(ctx, h)
		if err != nil {
			return err
		}
		defer conn.Close()
	}
	j, err := openJournal(filepath.Join(dir, "incidents.db"), c.EventsURL, c.Tenant)
	if err != nil {
		return err
	}
	defer j.db.Close()
	a.record = j.record
	var handler http.Handler = a
	var meter *otel.Hook
	if c.R07 != nil {
		// Isolate telemetry bursts from the service-check rate limit.
		gate := newAdapter(c)
		gate.verifier, gate.client, gate.healthy = a.verifier, a.client, a.healthy
		meter = otel.New(*c.R07, j.db, h, gate.authorizeTelemetry)
		stop := meter.Start(ctx)
		defer stop()
	}
	if c.R38 != nil {
		record, stop := router.TraceSink(j.db, func(t router.Trace) {
			if meter != nil && t.Meter {
				meter.RecordAI(t.Code != "OK" || t.Route == "byok", t.DurationUS, t.Tokens)
			}
		})
		defer stop()
		authorizeTip := func(r *http.Request, tenant string) (int, string) {
			flags := r.Header.Values("X-Vipro-Telemetry")
			if len(flags) > 1 {
				return http.StatusBadRequest, "INVALID_REQUEST"
			}
			status, code := a.authorizeImportTip(r, tenant)
			if status == http.StatusOK && meter != nil && len(flags) == 1 && flags[0] == "1" && !meter.ReserveAI() {
				return http.StatusServiceUnavailable, "OWN14_PROVIDER_UNAVAILABLE"
			}
			return status, code
		}
		tips := router.New(*c.R38, h, authorizeTip, record)
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == router.Path {
				tips.ServeHTTP(w, r)
				return
			}
			a.ServeHTTP(w, r)
		})
	}
	if c.TracesURL != "" {
		exporter, err := otlptracehttp.New(ctx, otlptracehttp.WithEndpointURL(c.TracesURL), otlptracehttp.WithHTTPClient(h))
		if err != nil {
			return err
		}
		provider := sdktrace.NewTracerProvider(sdktrace.WithBatcher(exporter, sdktrace.WithMaxQueueSize(1000)))
		defer provider.Shutdown(context.Background())
		handler = traceHandler(provider, handler)
	}
	if meter != nil {
		next := handler
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == otel.Path {
				meter.ServeHTTP(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
	ln, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(c.Port))))
	if err != nil {
		return err
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	server := &http.Server{
		Handler: handler, ReadTimeout: contract.Timeout, WriteTimeout: 2 * contract.Timeout,
		MaxHeaderBytes: 16384, BaseContext: func(net.Listener) context.Context { return ctx },
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if c.EventsURL != "" {
			j.replay(ctx, h, c.EventsToken)
		}
	}()
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	err = server.ServeTLS(ln, filepath.Join(dir, "access.crt"), filepath.Join(dir, "access.key"))
	cancel()
	<-done
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
