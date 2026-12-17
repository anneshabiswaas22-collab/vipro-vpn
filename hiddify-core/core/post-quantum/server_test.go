package hybrid

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/apache/arrow-go/v18/arrow/array"
	"github.com/apache/arrow-go/v18/arrow/flight"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func serverCert(t *testing.T, dir string) *tls.Config {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	require.NoError(t, err)
	private, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	public := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	require.NoError(t, os.WriteFile(filepath.Join(dir, "server.crt"), public, 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "server.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), 0600))
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(public))
	return &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
}

func TestHybridTLSAcrossAllViews(t *testing.T) {
	require.Equal(t, "/api/v2/vipro_vpn/post-quantum-hybrid-key-exchange", Path)
	require.Equal(t, "com.aether.r28.post_quantum_hybrid_key_exchange.v1", EventName)
	dir := fixture(t)
	s := openTest(t, dir)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	require.Error(t, s.Serve(t.Context(), ln))
	conf := serverCert(t, dir)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	address := ln.Addr().String()
	url := "https://" + address + Path
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: conf, ForceAttemptHTTP2: true}}
	defer client.CloseIdleConnections()
	call := func(path, role string, body []byte) []byte {
		t.Helper()
		method := "GET"
		if body != nil {
			method = "POST"
		}
		req, err := http.NewRequestWithContext(ctx, method, url+path, bytes.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Authorization", bearer(role))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", "query")
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		observation, err := Negotiated(*resp.TLS, 1, 1000, "tcp")
		require.NoError(t, err)
		require.Equal(t, "X25519MLKEM768", observation.Group)
		data, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Contains(t, []int{200, 202}, resp.StatusCode, string(data))
		return data
	}
	var job Job
	require.NoError(t, json.Unmarshal(call("", "all", encode(query())), &job))
	require.Equal(t, "queued", job.last().Status)
	stream := call("/"+job.ID+"/events", "all", nil)
	scan := bufio.NewScanner(bytes.NewReader(stream))
	var stages []string
	for scan.Scan() {
		if body, ok := strings.CutPrefix(scan.Text(), "data: "); ok {
			var event Event
			require.NoError(t, json.Unmarshal([]byte(body), &event))
			require.Equal(t, EventName, event.Name)
			stages = append(stages, event.Status)
		}
	}
	require.Equal(t, []string{"queued", "running", "completed"}, stages)
	require.NoError(t, json.Unmarshal(call("/"+job.ID, "all", nil), &job))
	require.Len(t, job.Page.Hits, 2)
	gql := encode(map[string]any{
		"query":     `query View($id:String!){result(id:$id){id checksum status page{hits{subject evidence{group observedAt}} nextCursor}}}`,
		"variables": map[string]any{"id": job.ID},
	})
	reply := string(call("/graphql", "all", gql))
	require.NotContains(t, reply, "errors")
	require.Contains(t, reply, job.last().Checksum)
	require.Contains(t, reply, job.Page.NextCursor)
	require.Contains(t, reply, `"subject":2`)
	denied := string(call("/graphql", "one", gql))
	require.Contains(t, denied, "query not found")
	require.NotContains(t, denied, job.last().Checksum)

	cc, err := grpc.NewClient("passthrough:///"+address, grpc.WithTransportCredentials(credentials.NewTLS(conf.Clone())), grpc.WithNoProxy())
	require.NoError(t, err)
	defer cc.Close()
	api := flight.NewFlightServiceClient(cc)
	ticket := &flight.Ticket{Ticket: []byte(job.ID)}
	auth := metadata.AppendToOutgoingContext(ctx, "authorization", bearer("all"))
	flightStream, err := api.DoGet(auth, ticket)
	require.NoError(t, err)
	reader, err := flight.NewRecordReader(flightStream)
	require.NoError(t, err)
	defer reader.Release()
	require.True(t, reader.Next())
	batch := reader.RecordBatch()
	require.Equal(t, int64(4), batch.NumRows())
	require.Equal(t, int32(2), batch.Column(0).(*array.Int32).Value(0))
	require.Contains(t, string(reader.LatestAppMetadata()), job.last().Checksum)
	require.False(t, reader.Next())
	require.NoError(t, reader.Err())
	for _, tc := range []struct {
		ctx  context.Context
		code codes.Code
	}{
		{ctx, codes.Unauthenticated}, {metadata.AppendToOutgoingContext(ctx, "authorization", bearer("blue")), codes.NotFound},
	} {
		stream, err := api.DoGet(tc.ctx, ticket)
		require.NoError(t, err)
		_, err = stream.Recv()
		require.Equal(t, tc.code, status.Code(err))
	}
	plain := conf.Clone()
	plain.CurvePreferences = []tls.CurveID{tls.X25519}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", address, plain)
	if conn != nil {
		conn.Close()
	}
	require.Error(t, err, "classical-only client unexpectedly connected")
	_, err = Negotiated(tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768}, 1, 1000, "tcp")
	require.ErrorIs(t, err, ErrInvalid)
	cc.Close()
	client.CloseIdleConnections()
	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(6 * time.Second):
		t.Fatal("server did not stop")
	}
}

func request(s *Service, method, path, role, body string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if role != "" {
		r.Header.Set("Authorization", bearer(role))
	}
	for i := 0; i < len(headers); i += 2 {
		r.Header.Add(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	s.rest(w, r)
	return w
}

func TestRESTBoundary(t *testing.T) {
	s := openTest(t, fixture(t))
	r := readerFor(s, "all")
	job := complete(t, s, r, "initial", query())
	path := Path + "/" + job.ID
	hdr := []string{"Content-Type", "application/json", "Idempotency-Key", "initial"}
	for _, tc := range []struct {
		code               int
		method, path, role string
		headers            []string
	}{
		{401, "GET", path, "", nil},
		{401, "GET", path, "all", []string{"Authorization", bearer("one")}},
		{404, "GET", path, "blue", nil}, {404, "GET", path + "/events", "one", nil},
		{404, "GET", Path + "/missing", "all", nil},
		{400, "GET", path + "?tenant=red", "all", nil},
		{405, "POST", path, "all", nil},
		{405, "GET", Path, "all", nil},
		{415, "POST", Path, "all", nil},
		{400, "POST", Path, "all", []string{"Content-Type", "application/json"}},
		{400, "POST", Path, "all", append(hdr, "Idempotency-Key", "different")},
		{400, "GET", path + "/events", "all", []string{"Last-Event-ID", "-1"}},
		{409, "GET", path + "/events", "all", []string{"Last-Event-ID", "4"}},
		{204, "GET", path + "/events", "all", []string{"Last-Event-ID", "3"}},
		{200, "POST", Path, "all", hdr},
	} {
		w := request(s, tc.method, tc.path, tc.role, string(encode(query())), tc.headers...)
		require.Equal(t, tc.code, w.Code, tc)
		if w.Code >= 400 {
			require.NotEmpty(t, w.Header().Get("X-Correlation-ID"))
		}
	}
	w := request(s, "GET", path+"/events", "all", "", "Last-Event-ID", "2")
	require.NotContains(t, w.Body.String(), "running")
	require.Contains(t, w.Body.String(), "completed")
	valid := string(encode(query()))
	for _, body := range []string{
		valid + valid, strings.Replace(valid, "v1", "v2", 1),
		`{"version":"internal.core.v1",` + valid[1:], `{"subject":9,` + valid[1:],
		`{"tenant":"red",` + valid[1:], `{"transport":"other",` + valid[1:],
		`{"sources":["profiles","profiles"],` + valid[1:], `{"sources":["missing"],` + valid[1:],
	} {
		require.Equal(t, 400, request(s, "POST", Path, "all", body, hdr...).Code, body)
	}
	require.Equal(t, 413, request(s, "POST", Path, "all", strings.Repeat("!", 8193), hdr...).Code)
	r.expires = 1
	require.Equal(t, 401, request(s, "GET", path, "all", "").Code)
}

func FuzzTenantIsolation(f *testing.F) {
	s := openTest(f, fixture(f))
	job := complete(f, s, readerFor(s, "all"), "private", query())
	f.Add("red")
	f.Add("../red")
	f.Add(bearer("all"))
	f.Add("red\x00blue")
	f.Fuzz(func(t *testing.T, value string) {
		path := Path + "/" + job.ID
		w := request(s, "GET", path, "blue", "", "X-Tenant-ID", value, "X-User-ID", value)
		require.Equal(t, 404, w.Code)
		require.NotContains(t, w.Body.String(), job.last().Checksum)
		w = request(s, "GET", path, "blue", "", "Authorization", value)
		require.Equal(t, 401, w.Code)
		raw := `{"tenant":` + strconv.Quote(value) + "," + string(encode(query()))[1:]
		w = request(s, "POST", Path, "blue", raw, "Content-Type", "application/json", "Idempotency-Key", "k")
		require.Contains(t, []int{400, 413}, w.Code)
	})
}
