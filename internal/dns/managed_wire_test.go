package dns

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/wraplink/dns-control/internal/agentregistry"
	"github.com/wraplink/dns-control/internal/allocation"
	"github.com/wraplink/dns-control/internal/domain"
	"github.com/wraplink/dns-control/internal/entitlement"
)

func TestManagedWire(t *testing.T) {
	const name = "www.google.com"
	const token = "isolated-test-only-token-123456789"
	answer := func(q *mdns.Msg) *mdns.Msg {
		m := new(mdns.Msg).SetReply(q)
		a, _ := mdns.NewRR(name + ". 30 IN A 192.0.2.1")
		if q.Question[0].Qtype == mdns.TypeAAAA {
			a, _ = mdns.NewRR(name + ". 30 IN AAAA 2001:db8::99")
		}
		if q.Question[0].Qtype == mdns.TypeHTTPS {
			a, _ = mdns.NewRR(name + ". 30 IN HTTPS 1 . alpn=h3 ipv4hint=192.0.2.1")
		}
		if q.Question[0].Qtype == mdns.TypeSVCB {
			a, _ = mdns.NewRR(name + ". 30 IN SVCB 1 other.example. ipv6hint=2001:db8::99")
		}
		glue, _ := mdns.NewRR("other.example. 30 IN A 192.0.2.2")
		m.Answer = []mdns.RR{a, glue}
		m.Extra = []mdns.RR{glue}
		return m
	}
	origin := wireOrigin(t, token, answer)
	defer origin.Close()
	resolver := NewResolver(nil)
	resolver.SetOriginAgent(origin.URL+"/unavailable,"+origin.URL, token)
	resolver.httpClient = origin.Client()
	rules, _ := domain.NewStore(nil)
	leases := allocation.NewStore()
	agents := agentregistry.NewStore()
	now := time.Now()
	snap := allocation.Snapshot{GeneratedAt: now, Revision: 138}
	for index, ip := range []string{"198.51.100.1", "198.51.100.2"} {
		agents.Upsert(ip, "test", agentregistry.Capacity{SNI: 1})
		snap.Leases = append(snap.Leases, allocation.Lease{ID: ip, AgentID: ip, Domain: name, Type: allocation.TypeSNI, State: allocation.StateActive, Address: ip, AddressIPv6: []string{"2001:db8::1", "2001:db8::2"}[index], ExpiresAt: now.Add(time.Minute)})
	}
	if err := leases.ReplaceSharedSnapshot(snap, time.Minute); err != nil {
		t.Fatal(err)
	}
	access := entitlement.NewStore(time.Minute)
	handler := NewHandler(resolver, rules, leases, access, 30, agents)
	for _, network := range []string{"udp", "tcp", "tcp-tls", "udp6", "tcp6"} {
		t.Run(network, func(t *testing.T) {
			client := &mdns.Client{Net: network}
			server := &mdns.Server{Handler: handler}
			var addr net.Addr
			var err error
			host := "127.0.0.1"
			if network == "udp6" || network == "tcp6" {
				host = "::1"
			}
			if network == "udp" || network == "udp6" {
				server.PacketConn, err = net.ListenPacket(network, net.JoinHostPort(host, "0"))
				if err != nil {
					t.Fatal(err)
				}
				addr = server.PacketConn.LocalAddr()
			} else {
				server.Listener, err = net.Listen("tcp", net.JoinHostPort(host, "0"))
				if err != nil {
					t.Fatal(err)
				}
				addr = server.Listener.Addr()
				if network == "tcp-tls" {
					roots := x509.NewCertPool()
					roots.AddCert(origin.Certificate())
					client.TLSConfig = &tls.Config{RootCAs: roots}
					server.Listener = tls.NewListener(server.Listener, origin.TLS.Clone())
				}
			}
			ready := make(chan struct{})
			server.NotifyStartedFunc = func() { close(ready) }
			go server.ActivateAndServe()
			<-ready
			defer server.Shutdown()
			for _, mode := range []string{"developer", "gaming"} {
				access.Replace(entitlement.Snapshot{Entitlements: []entitlement.Item{{ClientIP: host, ConnectionMode: mode, ExpiresAt: now.Add(time.Hour), RemainingBytes: 1000, DataLimitBytes: 2000}}})
				for _, strategy := range []string{"selective", "hijack_all"} {
					for _, policy := range []domain.Mode{domain.ModeHijack, domain.ModeNormal} {
						if err := rules.Publish([]domain.Rule{{Domain: name, Mode: policy}}, nil, strategy); err != nil {
							t.Fatal(err)
						}
						for _, qtype := range []uint16{mdns.TypeA, mdns.TypeAAAA, mdns.TypeHTTPS, mdns.TypeSVCB} {
							m, _, err := client.Exchange(new(mdns.Msg).SetQuestion(name+".", qtype), addr.String())
							if err != nil || m.Rcode != 0 {
								t.Fatalf("%s %v %v", mode, m, err)
							}
							if policy == domain.ModeNormal {
								if len(m.Answer) != 2 || m.Answer[0].String() != answer(new(mdns.Msg).SetQuestion(name+".", qtype)).Answer[0].String() {
									t.Fatal(m)
								}
								continue
							}
							if qtype == mdns.TypeHTTPS || qtype == mdns.TypeSVCB {
								if len(m.Answer)+len(m.Extra) != 0 {
									t.Fatal(m)
								}
								continue
							}
							if len(m.Answer) != 1 || len(m.Extra) != 0 {
								t.Fatalf("%s %s leaked: %v", mode, strategy, m)
							}
							if qtype == mdns.TypeAAAA {
								ip := m.Answer[0].(*mdns.AAAA).AAAA.String()
								if ip != "2001:db8::1" && ip != "2001:db8::2" {
									t.Fatal(m)
								}
								continue
							}
							if _, ok := agents.Get(m.Answer[0].(*mdns.A).A.String()); !ok {
								t.Fatalf("%s %s leaked: %v", mode, strategy, m)
							}
						}
					}
				}
			}
		})
	}
}
