package dns

import (
	"crypto/tls"
	"fmt"
	"log"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
)

type Server struct {
	listen    string
	handler   mdns.Handler
	tlsServer *mdns.Server
	onStarted func(*mdns.Server)
}

func NewServer(
	listen string,
	handler mdns.Handler,
) *Server {
	return &Server{
		listen:  listen,
		handler: handler,
	}
}

// EnableTLS loads the server certificate before any listener starts.
func (s *Server) EnableTLS(listen, certFile, keyFile string) error {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("load DNS over TLS certificate: %w", err)
	}
	// Reload the pair on new handshakes; retain the last valid pair if renewal
	// temporarily leaves the files missing or inconsistent.
	var mu sync.Mutex
	var nextCheck time.Time
	getCertificate := func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		if now := time.Now(); !now.Before(nextCheck) {
			nextCheck = now.Add(time.Minute)
			if next, err := tls.LoadX509KeyPair(certFile, keyFile); err == nil {
				cert = next
			} else {
				log.Printf("dns: TLS certificate reload failed; retaining last valid certificate: %v", err)
			}
		}
		current := cert
		return &current, nil
	}
	s.tlsServer = &mdns.Server{
		Addr:      listen,
		Net:       "tcp-tls",
		Handler:   s.handler,
		TLSConfig: &tls.Config{GetCertificate: getCertificate, MinVersion: tls.VersionTLS12},
	}
	return nil
}

func (s *Server) Start() error {
	if s.listen == "" {
		return fmt.Errorf("DNS listen address is empty")
	}

	servers := []*mdns.Server{
		{Addr: s.listen, Net: "udp", Handler: s.handler},
		{Addr: s.listen, Net: "tcp", Handler: s.handler},
	}
	if s.tlsServer != nil {
		servers = append(servers, s.tlsServer)
	}

	errCh := make(chan error, len(servers))
	for _, server := range servers {
		server.NotifyStartedFunc = func() {
			log.Printf("dns: %s listening on %s", server.Net, server.Addr)
			if s.onStarted != nil {
				s.onStarted(server)
			}
		}
		go func() {
			if err := server.ListenAndServe(); err != nil {
				errCh <- fmt.Errorf("%s DNS: %w", server.Net, err)
				return
			}
			errCh <- nil
		}()
	}
	return <-errCh
}
