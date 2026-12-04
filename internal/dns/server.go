package dns

import (
	"crypto/tls"
	"fmt"
	"log"

	mdns "github.com/miekg/dns"
)

type Server struct {
	listen    string
	handler   mdns.Handler
	tlsServer *mdns.Server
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
	s.tlsServer = &mdns.Server{
		Addr:      listen,
		Net:       "tcp-tls",
		Handler:   s.handler,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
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
		server.NotifyStartedFunc = func() { log.Printf("dns: %s listening on %s", server.Net, server.Addr) }
		go func() {
			if err := server.ListenAndServe(); err != nil {
				errCh <- fmt.Errorf("%s DNS: %w", server.Net, err)
			}
		}()
	}
	return <-errCh
}
