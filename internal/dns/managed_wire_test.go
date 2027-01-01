package dns

import (
	"context"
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
	t.Run("legacy", func(t *testing.T) { testManagedWire(t, false) })
	t.Run("alias", func(t *testing.T) { testManagedWire(t, true) })
}

func testManagedWire(t *testing.T, aware bool) {
	const name = "alias.invalid"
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
		if aware && (q.Question[0].Qtype == mdns.TypeA || q.Question[0].Qtype == mdns.TypeAAAA) {
			a.Header().Name = "shared.invalid."
			alias, _ := mdns.NewRR("alias.invalid. 4 IN CNAME shared.invalid.")
			m.Answer = []mdns.RR{alias, a}
			m.AuthenticatedData = true
		}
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
	for index, ip := range []string{"11.1.1.1", "11.1.1.2"} {
		agents.Upsert(ip, "test", agentregistry.Capacity{SNI: 1})
		agents.SetDiagnostics(ip, agentregistry.Diagnostics{SNIEnabled: true, AdvertisedIPs: []string{ip, []string{"2600:abcd::1", "2600:abcd::2"}[index]}}, "")
		snap.Leases = append(snap.Leases, allocation.Lease{ID: ip, AgentID: ip, Domain: name, Type: allocation.TypeSNI, State: allocation.StateActive, Address: ip, AddressIPv6: []string{"2600:abcd::1", "2600:abcd::2"}[index], ExpiresAt: now.Add(time.Minute)})
	}
	if err := leases.ReplaceSharedSnapshot(snap, time.Minute); err != nil {
		t.Fatal(err)
	}
	access := entitlement.NewStore(time.Minute)
	handler := NewHandler(resolver, rules, leases, access, 30, agents)
	handler.SelectEdge = func(context.Context, []byte) (string, error) { return "11.1.1.1", nil }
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
				access.Replace(entitlement.Snapshot{Entitlements: []entitlement.Item{{EntitlementID: "session1", ClientIP: host, ConnectionMode: mode, ExpiresAt: now.Add(time.Hour), RemainingBytes: 1000, DataLimitBytes: 2000}}})
				for _, strategy := range []string{"selective", "hijack_all"} {
					for _, policy := range []domain.Mode{domain.ModeHijack, domain.ModeNormal} {
						if err := rules.Publish([]domain.Rule{{Domain: name, Mode: policy}}, nil, strategy, domain.EdgePolicySettings{Revision: 1, Strategy: "session", Enabled: aware, Timeout: 30, CNAME: aware, Depth: 8, Lifetime: 30}); err != nil {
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
							if len(m.Answer) != 1 || len(m.Extra) != 0 || m.Answer[0].Header().Name != "alias.invalid." || (aware && (m.Answer[0].Header().Ttl != 4 || m.AuthenticatedData)) {
								t.Fatalf("%s %s leaked: %v", mode, strategy, m)
							}
							if qtype == mdns.TypeAAAA {
								ip := m.Answer[0].(*mdns.AAAA).AAAA.String()
								if ip != "2600:abcd::1" && (aware || ip != "2600:abcd::2") {
									t.Fatal(m)
								}
								continue
							}
							if _, ok := agents.Get(m.Answer[0].(*mdns.A).A.String()); !ok || (aware && m.Answer[0].(*mdns.A).A.String() != "11.1.1.1") {
								t.Fatalf("%s %s leaked: %v", mode, strategy, m)
							}
						}
					}
				}
			}
		})
	}
}
