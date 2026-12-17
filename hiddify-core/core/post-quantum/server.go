package hybrid

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"time"

	"github.com/apache/arrow-go/v18/arrow/flight"
	"google.golang.org/grpc"
)

// Serve uses Go's native TLS 1.3 hybrid groups. Neither an unavailable
// pool nor a client with only classical groups can relax this policy.
func (s *Service) Serve(ctx context.Context, ln net.Listener) error {
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || !addr.IP.IsLoopback() {
		return ErrInvalid
	}
	keyPath := filepath.Join(s.dir, "server.key")
	if !private(keyPath, false) {
		return errors.New("a private server.key is required")
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(s.dir, "server.crt"), keyPath)
	if err != nil {
		return err
	}
	rpc := grpc.NewServer(grpc.MaxRecvMsgSize(1024))
	defer rpc.Stop()
	flight.RegisterFlightServiceServer(rpc, &flightView{service: s})
	mux := http.NewServeMux()
	mux.Handle("/arrow.flight.protocol.FlightService/DoGet", rpc)
	mux.HandleFunc("/", s.rest)
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024},
	}
	server := &http.Server{
		Handler: http.NewCrossOriginProtection().Handler(mux), TLSConfig: cfg,
		ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 8 * time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192,
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	done := make(chan error, 1)
	go func() { done <- server.ServeTLS(ln, "", "") }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	case <-s.ctx.Done():
	}
	stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Shutdown(stop); err != nil {
		return errors.Join(err, server.Close())
	}
	return nil
}
