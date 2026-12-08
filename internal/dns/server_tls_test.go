package dns

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/wraplink/dns-control/internal/domain"
	"github.com/wraplink/dns-control/internal/entitlement"
)

func TestDNSOverTLSUsesSourceIPEntitlement(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	certificate := fixture.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	fixture.Close()

	key, err := x509.MarshalPKCS8PrivateKey(certificate.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	for _, file := range []struct {
		path string
		typ  string
		data []byte
	}{
		{certFile, "CERTIFICATE", certificate.Certificate[0]},
		{keyFile, "PRIVATE KEY", key},
	} {
		if err := os.WriteFile(file.path, pem.EncodeToMemory(&pem.Block{Type: file.typ, Bytes: file.data}), 0600); err != nil {
			t.Fatal(err)
		}
	}

	domains, err := domain.NewStore([]domain.Rule{{Domain: "dot.example", Mode: domain.ModeSpecificIP, SpecificIP: "192.0.2.10"}})
	if err != nil {
		t.Fatal(err)
	}
	access := entitlement.NewStore(time.Minute)
	server := NewServer(":53", NewHandler(nil, domains, nil, access, 30))
	if err := server.EnableTLS("127.0.0.1:0", certFile, keyFile); err != nil {
		t.Fatal(err)
	}
	dot := server.tlsServer
	listener, err := tls.Listen("tcp", dot.Addr, dot.TLSConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	dot.Listener = listener
	ready, done := make(chan struct{}), make(chan error, 1)
	dot.NotifyStartedFunc = func() { close(ready) }
	go func() { done <- dot.ActivateAndServe() }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("start DNS over TLS: %v", err)
	case <-time.After(time.Second):
		t.Fatal("DNS over TLS listener did not start")
	}
	defer dot.Shutdown()

	query := new(mdns.Msg).SetQuestion("dot.example.", mdns.TypeA)
	client := &mdns.Client{
		Net:       dot.Net,
		Timeout:   time.Second,
		TLSConfig: &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"},
	}

	for _, test := range []struct {
		source string
		rcode  int
	}{
		{"127.0.0.2", mdns.RcodeRefused},
		{"127.0.0.1", mdns.RcodeSuccess},
	} {
		access.Replace(entitlement.Snapshot{Entitlements: []entitlement.Item{{
			ClientIP: test.source, ConnectionMode: "developer", ExpiresAt: time.Now().Add(time.Minute),
			DataLimitBytes: 2000, RemainingBytes: 1000,
		}}})
		reply, _, err := client.Exchange(query, listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if reply.Rcode != test.rcode {
			t.Fatalf("grant for %s: got %s, want %s", test.source, mdns.RcodeToString[reply.Rcode], mdns.RcodeToString[test.rcode])
		}
		if test.rcode == mdns.RcodeSuccess {
			if len(reply.Answer) != 1 || reply.Answer[0].String() != "dot.example.\t30\tIN\tA\t192.0.2.10" {
				t.Fatalf("unexpected managed answer: %v", reply.Answer)
			}
		}
	}
}

func TestDNSOverTLSProductionStartup(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	cert := fixture.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	fixture.Close()
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600); err != nil {
		t.Fatal(err)
	}
	handler := mdns.HandlerFunc(func(w mdns.ResponseWriter, q *mdns.Msg) {
		_ = w.WriteMsg(new(mdns.Msg).SetReply(q))
	})
	server := NewServer("127.0.0.1:0", handler)
	if err := server.EnableTLS("127.0.0.1:0", certFile, keyFile); err != nil {
		t.Fatal(err)
	}
	ready := make(chan *mdns.Server, 3)
	done := make(chan error, 1)
	server.onStarted = func(listener *mdns.Server) { ready <- listener }
	go func() { done <- server.Start() }()
	listeners := make(map[string]*mdns.Server)
	for i := 0; i < 3; i++ {
		select {
		case listener := <-ready:
			listeners[listener.Net] = listener
			t.Cleanup(func() { _ = listener.Shutdown() })
		case err := <-done:
			t.Fatalf("start DNS: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("DNS startup timed out")
		}
	}
	dot := listeners["tcp-tls"]
	for _, network := range []string{"udp", "tcp"} {
		listener := listeners[network]
		var addr string
		if network == "udp" {
			addr = listener.PacketConn.LocalAddr().String()
		} else {
			addr = listener.Listener.Addr().String()
		}
		client := &mdns.Client{Net: network, Timeout: time.Second}
		reply, _, err := client.Exchange(new(mdns.Msg).SetQuestion("dot.example.", mdns.TypeA), addr)
		if err != nil || reply.Rcode != mdns.RcodeSuccess {
			t.Fatalf("%s query: reply=%v err=%v", network, reply, err)
		}
	}
	client := &mdns.Client{
		Net:       "tcp-tls",
		Timeout:   time.Second,
		TLSConfig: &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"},
	}
	addr := dot.Listener.Addr().(*net.TCPAddr).String()
	q := new(mdns.Msg).SetQuestion("dot.example.", mdns.TypeA)
	for i := 0; i < 2; i++ {
		reply, _, err := client.Exchange(q, addr)
		if err != nil || reply.Rcode != mdns.RcodeSuccess {
			t.Fatalf("DoT query: reply=%v err=%v", reply, err)
		}
		// Cached certificate must remain usable if the key disappears.
		if i == 0 {
			if err := os.Remove(keyFile); err != nil {
				t.Fatal(err)
			}
		}
	}
}
