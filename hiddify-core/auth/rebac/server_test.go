package rebac

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hiddify/hiddify-core/ai/router"
	"github.com/hiddify/hiddify-core/auth/rebac/contract"
	"github.com/hiddify/hiddify-core/telemetry/otel"
	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"google.golang.org/grpc/metadata"
)

func TestEnrollmentValidation(t *testing.T) {
	localConfig, _ := local("operator")
	require.True(t, localConfig.valid())
	cfg := remoteConfig()
	require.True(t, cfg.valid())
	cfg.Local = localConfig.Local
	require.False(t, cfg.valid())
	cfg.Local = nil
	cfg.R22.JWKS = "http://id.example.org/"
	require.False(t, cfg.valid())
	localConfig.EventsURL = "https://example.org/events"
	require.False(t, localConfig.valid())
	localConfig.EventsToken = "sink"
	require.True(t, localConfig.valid())
	localConfig.Local.Role = "admin"
	require.False(t, localConfig.valid())
	dir := t.TempDir()
	require.Error(t, Serve(t.Context(), dir))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte("{}"), 0600))
	require.Error(t, Serve(t.Context(), dir))
	require.NoError(t, os.Chmod(dir, 0755))
	require.Error(t, Serve(t.Context(), dir))
}

func TestOwnerWiringAndProbe(t *testing.T) {
	var probed atomic.Bool
	health := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probed.Store(r.Method == "GET" && r.URL.Path == "/healthz" && r.Header.Get("Authorization") == "")
		w.WriteHeader(200)
	}))
	defer health.Close()
	cfg := remoteConfig()
	cfg.R22.HealthURL = health.URL + "/healthz"
	a := newAdapter(cfg)
	conn, err := a.connect(t.Context(), health.Client())
	require.NoError(t, err)
	defer conn.Close()
	require.True(t, a.healthy(t.Context()))
	require.True(t, probed.Load())
	require.NotNil(t, a.verifier)
	require.NotNil(t, a.client)
}

func TestDesktopHTTPSToCore(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	config, token := local("operator")
	config.R38 = &router.Config{OfflineOnly: true}
	config.R07 = &otel.Config{LocalOnly: true}
	// Use the standard library's ephemeral loopback test certificate.
	fixture := httptest.NewTLSServer(http.NotFoundHandler())
	pair := fixture.TLS.Certificates[0]
	config.Port = uint16(fixture.Listener.Addr().(*net.TCPAddr).Port)
	fixture.Close()
	certFile := filepath.Join(dir, "access.crt")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]})
	require.NoError(t, os.WriteFile(certFile, cert, 0600))
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "access.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600))
	data, _ := json.Marshal(config)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), data, 0600))
	port := strconv.Itoa(int(config.Port))
	addr := "127.0.0.1:" + port
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, dir) }()
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(cert))
	tlsConfig := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	require.Eventually(t, func() bool {
		conn, err := tls.Dial("tcp", addr, tlsConfig)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	}, 2*time.Second, 5*time.Millisecond)
	for _, name := range []string{"VIPRO_REBAC_TENANT", "VIPRO_REBAC_PORT", "VIPRO_REBAC_CERT_FILE", "VIPRO_REBAC_TOKEN_FILE"} {
		t.Setenv(name, "")
		require.NoError(t, os.Unsetenv(name))
	}
	require.True(t, contract.AllowServiceCheck(ctx, "proxy"))
	withTicket := func(key string) context.Context {
		return metadata.NewIncomingContext(ctx, metadata.Pairs(contract.TicketHeader, key))
	}
	require.False(t, contract.AllowServiceCheck(withTicket("unexpected"), "proxy"))
	t.Setenv("VIPRO_REBAC_TENANT", "acme")
	require.False(t, contract.AllowServiceCheck(ctx, "proxy"))
	t.Setenv("VIPRO_REBAC_PORT", port)
	t.Setenv("VIPRO_REBAC_CERT_FILE", certFile)
	require.False(t, contract.AllowServiceCheck(ctx, "proxy"))
	h := httpClient()
	h.Transport.(*http.Transport).TLSClientConfig = tlsConfig
	defer h.CloseIdleConnections()
	body := `{"tenant_id":"acme","version":"contracts.ai.router.openai.v1","transport":"http","host_kind":"name","private_parts":"absent"}`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+router.Path, strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-Vipro-Telemetry", "1")
	req.Header.Set("Content-Type", "application/json")
	resp, err := h.Do(req)
	require.NoError(t, err)
	var advice struct{ Tip, Route string }
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&advice))
	resp.Body.Close()
	require.Equal(t, "local", advice.Route)
	require.Equal(t, "unencrypted", advice.Tip)

	usage := `{"version":"contracts.telemetry.otel.v1","tenant_id":"acme","operation":"core.start","outcome":"ok","duration_us":"42"}`
	req, err = http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+otel.Path, strings.NewReader(usage))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err = h.Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusAccepted, resp.StatusCode)
	var recorded struct {
		Code    string
		Sampled bool
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&recorded))
	resp.Body.Close()
	require.Equal(t, "LOCAL_ONLY", recorded.Code)
	require.True(t, recorded.Sampled)

	issue := func() context.Context {
		data, _ := json.Marshal(query(contract.Run))
		req, err := http.NewRequestWithContext(ctx, "POST", "https://"+addr+contract.Path, bytes.NewReader(data))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := h.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, 200, resp.StatusCode)
		var d decision
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&d))
		require.NotEmpty(t, d.Ticket)
		return withTicket(d.Ticket)
	}
	ticket := issue()
	require.True(t, contract.AllowServiceCheck(ticket, "proxy"))
	require.False(t, contract.AllowServiceCheck(ticket, "proxy"))
	require.False(t, contract.AllowServiceCheck(issue(), "other"))
	t.Setenv("VIPRO_REBAC_TENANT", "other")
	require.False(t, contract.AllowServiceCheck(issue(), "proxy"))
	cancel()
	require.NoError(t, <-done)
	db, err := bolt.Open(filepath.Join(dir, "incidents.db"), 0600, &bolt.Options{ReadOnly: true, Timeout: time.Second})
	require.NoError(t, err)
	defer db.Close()
	require.NoError(t, db.View(func(tx *bolt.Tx) error {
		// The authorized AI request and the start must survive a clean stop.
		b := tx.Bucket([]byte("vipro_vpn_telemetry_slo_windows_f11"))
		require.NotNil(t, b)
		require.Equal(t, 2, b.Stats().KeyN)
		return nil
	}))
	require.False(t, contract.AllowServiceCheck(metadata.NewIncomingContext(t.Context(), metadata.Pairs(contract.TicketHeader, "expired")), "proxy"))
}

func TestRestartReplayAndRedaction(t *testing.T) {
	file := filepath.Join(t.TempDir(), "incidents.db")
	c, token := local("reader")
	var deliveries atomic.Int32
	var key string
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		data := string(b)
		if r.Header.Get("Authorization") != "Bearer sink" || !strings.Contains(data, eventType) || strings.Contains(data, hash("proxy")) || strings.Contains(data, token) {
			t.Error("invalid event payload or credentials")
		}
		id := r.Header.Get("Idempotency-Key")
		if deliveries.Add(1) == 1 {
			key = id
			w.WriteHeader(503)
			return
		}
		if key == "" || id != key {
			t.Error("changed idempotency key")
		}
		w.WriteHeader(202)
	}))
	defer sink.Close()
	j, err := openJournal(file, sink.URL, c.Tenant)
	require.NoError(t, err)
	a := newAdapter(c)
	a.record = j.record
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSampler(sdktrace.AlwaysSample()), sdktrace.WithSpanProcessor(recorder))
	defer provider.Shutdown(t.Context())
	d := ask(t, traceHandler(provider, a), query(contract.Run), token, 403)
	require.Len(t, recorder.Ended(), 1)
	count := func(j *journal, bucket []byte) int {
		var n int
		require.NoError(t, j.db.View(func(tx *bolt.Tx) error { n = tx.Bucket(bucket).Stats().KeyN; return nil }))
		return n
	}
	require.Equal(t, 1, count(j, incidents))
	require.False(t, j.replayOne(t.Context(), sink.Client(), "sink"))
	require.Equal(t, 1, count(j, pending))
	require.NoError(t, j.db.Close())
	_, err = openJournal(file, sink.URL, "other")
	require.ErrorContains(t, err, "another tenant")
	reopened, err := openJournal(file, sink.URL, c.Tenant)
	require.NoError(t, err)
	defer reopened.db.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() { reopened.replay(ctx, sink.Client(), "sink"); close(done) }()
	require.Eventually(t, func() bool { return count(reopened, pending) == 0 }, time.Second, time.Millisecond)
	cancel()
	<-done
	require.Equal(t, d.ID, key)
	require.Equal(t, int32(2), deliveries.Load())
	require.Equal(t, 1, count(reopened, incidents))
	// A failed incident transaction cannot produce an affirmative decision.
	ask(t, a, query(contract.Run), token, 503)
}

func TestOutboxBackpressureRollsBackHistory(t *testing.T) {
	j, err := openJournal(filepath.Join(t.TempDir(), "incidents.db"), "https://events.example.org", "acme")
	require.NoError(t, err)
	defer j.db.Close()
	require.NoError(t, j.db.Update(func(tx *bolt.Tx) error {
		out, err := tx.CreateBucketIfNotExists(pending)
		if err != nil {
			return err
		}
		for i := range 1000 {
			if err := out.Put(sequence(uint64(i)), []byte("pending")); err != nil {
				return err
			}
		}
		return nil
	}))
	q := query(contract.Read)
	d := decision{Code: "PERMISSION_DENIED", ID: "event"}
	require.ErrorContains(t, j.record(q, d), "outbox full")
	require.NoError(t, j.db.View(func(tx *bolt.Tx) error {
		require.Nil(t, tx.Bucket(incidents))
		require.Equal(t, 1000, tx.Bucket(pending).Stats().KeyN)
		return nil
	}))
}

func TestStandaloneIncidentRotation(t *testing.T) {
	j, err := openJournal(filepath.Join(t.TempDir(), "incidents.db"), "", "acme")
	require.NoError(t, err)
	defer j.db.Close()
	for i := range 1001 {
		require.NoError(t, j.record(query(contract.Run), decision{ID: strconv.Itoa(i), Code: "PERMISSION_DENIED"}))
	}
	require.NoError(t, j.db.View(func(tx *bolt.Tx) error {
		history := tx.Bucket(incidents)
		require.Equal(t, 1000, history.Stats().KeyN)
		require.Nil(t, history.Get(sequence(1)))
		require.NotNil(t, history.Get(sequence(1001)))
		require.Nil(t, tx.Bucket(pending))
		return nil
	}))
}
