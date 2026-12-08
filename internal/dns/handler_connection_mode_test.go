package dns

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/wraplink/dns-control/internal/agentregistry"
	"github.com/wraplink/dns-control/internal/allocation"
	"github.com/wraplink/dns-control/internal/domain"
	"github.com/wraplink/dns-control/internal/entitlement"
)

type memoryDNSWriter struct {
	clientIP net.IP
	response *mdns.Msg
}

func (w *memoryDNSWriter) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53}
}
func (w *memoryDNSWriter) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: w.clientIP, Port: 54444}
}
func (w *memoryDNSWriter) WriteMsg(msg *mdns.Msg) error {
	w.response = msg.Copy()
	return nil
}
func (w *memoryDNSWriter) Write([]byte) (int, error) { return 0, nil }
func (w *memoryDNSWriter) Close() error              { return nil }
func (w *memoryDNSWriter) TsigStatus() error         { return nil }
func (w *memoryDNSWriter) TsigTimersOnly(bool)       {}
func (w *memoryDNSWriter) Hijack()                   {}

func TestPerClientModeChangesActualDNSAnswer(t *testing.T) {
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream := &mdns.Server{
		PacketConn: packetConn,
		Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
			m := new(mdns.Msg)
			m.SetReply(r)
			m.Answer = []mdns.RR{&mdns.A{
				Hdr: mdns.RR_Header{Name: r.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 30},
				A:   net.ParseIP("192.0.2.10"),
			}}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = upstream.ActivateAndServe() }()
	defer upstream.Shutdown()

	rules, err := domain.NewStore([]domain.Rule{{
		Domain: "playstation.com", Mode: domain.ModeHijack,
		ConnectionModes: []string{"gaming"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	leases := allocation.NewStore()
	leases.EnsurePending("playstation.com", allocation.TypeSNI)
	pending := leases.Poll("test-edge", 1, 0)
	if len(pending) != 1 || !leases.Activate(pending[0].ID, "test-edge", "198.51.100.30", "playstation.com", "") {
		t.Fatal("could not activate managed DNS lease")
	}

	access := entitlement.NewStore(time.Minute)
	expires := time.Now().Add(time.Hour)
	access.Replace(entitlement.Snapshot{Entitlements: []entitlement.Item{
		{ClientIP: "203.0.113.10", ConnectionMode: "gaming", DataLimitBytes: 2000, RemainingBytes: 1000, ExpiresAt: expires},
		{ClientIP: "203.0.113.11", ConnectionMode: "streaming", DataLimitBytes: 2000, RemainingBytes: 1000, ExpiresAt: expires},
		{ClientIP: "203.0.113.12", ConnectionMode: "smart", DataLimitBytes: 2000, RemainingBytes: 1000, ExpiresAt: expires},
		{ClientIP: "2001:0db8::10", ConnectionMode: "gaming", DataLimitBytes: 2000, RemainingBytes: 1000, ExpiresAt: expires},
	}})

	agents := agentregistry.NewStore()
	agents.Upsert("test-edge", "test", agentregistry.Capacity{SNI: 1})
	agents.SetDiagnostics("test-edge", agentregistry.Diagnostics{SNIEnabled: true, GamingDynamicEnabled: true, AdvertisedIPs: []string{"198.51.100.30"}}, "")
	edge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire, err := io.ReadAll(r.Body)
		var q mdns.Msg
		if err != nil || q.Unpack(wire) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		m := new(mdns.Msg)
		m.SetReply(&q)
		m.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: q.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 30}, A: net.ParseIP("192.0.2.10")}}
		payload, err := m.Pack()
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(payload)
	}))
	defer edge.Close()
	resolver := NewResolver([]string{packetConn.LocalAddr().String()})
	resolver.SetGamingEdges([]string{edge.URL}, "test-token")
	handler := NewHandler(resolver, rules, leases, access, 30, agents)
	for _, tc := range []struct {
		client, want string
	}{
		{"203.0.113.10", "198.51.100.30"},
		{"203.0.113.11", "192.0.2.10"},
		{"203.0.113.12", "198.51.100.30"},
		{"203.0.113.13", ""},
		{"::ffff:203.0.113.10", "198.51.100.30"},
		{"2001:db8::10", "198.51.100.30"},
		{"2001:db8::11", ""},
	} {
		t.Run(tc.client, func(t *testing.T) {
			w := &memoryDNSWriter{clientIP: net.ParseIP(tc.client)}
			q := new(mdns.Msg)
			q.SetQuestion("unmanaged.example.", mdns.TypeA)
			handler.ServeDNS(w, q)
			if tc.want == "" {
				if w.response == nil || w.response.Rcode != mdns.RcodeRefused {
					t.Fatalf("unauthorized client should receive REFUSED: %#v", w.response)
				}
				return
			}
			if w.response == nil || len(w.response.Answer) != 1 {
				t.Fatalf("no DNS answer: %#v", w.response)
			}
			answer, ok := w.response.Answer[0].(*mdns.A)
			if !ok || answer.A.String() != tc.want {
				t.Fatalf("got %v, want A %s", w.response.Answer, tc.want)
			}
		})
	}
}

func TestGamingMultiEdgeAnswers(t *testing.T) {
	edge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire, err := io.ReadAll(r.Body)
		var q mdns.Msg
		if err != nil || q.Unpack(wire) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		m := new(mdns.Msg)
		m.SetReply(&q)
		if q.Question[0].Qtype == mdns.TypeA {
			m.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: q.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 30}, A: net.ParseIP("192.0.2.99")}}
		}
		payload, err := m.Pack()
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(payload)
	}))
	defer edge.Close()
	resolver := NewResolver(nil)
	resolver.SetGamingEdges([]string{edge.URL}, "test-token")
	rules, err := domain.NewStore(nil)
	if err != nil {
		t.Fatal(err)
	}
	access := entitlement.NewStore(time.Minute)
	access.Replace(entitlement.Snapshot{Entitlements: []entitlement.Item{
		{ClientIP: "203.0.113.10", ConnectionMode: "gaming", DataLimitBytes: 2000, RemainingBytes: 1000, ExpiresAt: time.Now().Add(time.Hour)},
	}})
	agents := agentregistry.NewStore()
	now := time.Now()
	agents.ReplaceSnapshot([]agentregistry.Agent{
		{ID: "a", Status: agentregistry.StatusOnline, LastSeenAt: now, Capacity: agentregistry.Capacity{SNI: 1}, Diagnostics: agentregistry.Diagnostics{SNIEnabled: true, GamingDynamicEnabled: true, AdvertisedIPs: []string{"198.51.100.1", "2001:db8::1", "198.51.100.99"}}},
		{ID: "b", Status: agentregistry.StatusOnline, LastSeenAt: now, Capacity: agentregistry.Capacity{SNI: 1}, Diagnostics: agentregistry.Diagnostics{SNIEnabled: true, GamingDynamicEnabled: true, AdvertisedIPs: []string{"198.51.100.2", "2001:db8::2", "198.51.100.1"}}},
		{ID: "c", Status: agentregistry.StatusOffline, LastSeenAt: now, Capacity: agentregistry.Capacity{SNI: 1}, Diagnostics: agentregistry.Diagnostics{SNIEnabled: true, GamingDynamicEnabled: true, AdvertisedIPs: []string{"198.51.100.3"}}},
		{ID: "d", Status: agentregistry.StatusOnline, LastSeenAt: now.Add(-time.Hour), Capacity: agentregistry.Capacity{SNI: 1}, Diagnostics: agentregistry.Diagnostics{SNIEnabled: true, GamingDynamicEnabled: true, AdvertisedIPs: []string{"198.51.100.4"}}},
	})
	leases := allocation.NewStore()
	leases.ReconcilePolicies([]domain.Rule{{
		Domain: "route.example", Mode: domain.ModeRoute,
		Route:      &domain.RoutePolicy{DestinationIP: "192.0.2.99", Protocol: "tcp_udp"},
		Assignment: &domain.RouteAssignment{AgentID: "a", PublicIP: "198.51.100.99", Generation: 1},
	}})
	handler := NewHandler(resolver, rules, leases, access, 30, agents)
	for _, tc := range []struct {
		qtype         uint16
		first, second string
	}{
		{mdns.TypeA, "198.51.100.1", "198.51.100.2"},
		{mdns.TypeA, "198.51.100.2", "198.51.100.1"},
		{mdns.TypeAAAA, "2001:db8::1", "2001:db8::2"},
		{mdns.TypeAAAA, "2001:db8::2", "2001:db8::1"},
	} {
		w := &memoryDNSWriter{clientIP: net.ParseIP("203.0.113.10")}
		q := new(mdns.Msg)
		q.SetQuestion("unmanaged.example.", tc.qtype)
		handler.ServeDNS(w, q)
		if w.response == nil || w.response.Rcode != mdns.RcodeSuccess || len(w.response.Answer) != 2 {
			t.Fatalf("unexpected response: %v", w.response)
		}
		for i, want := range []string{tc.first, tc.second} {
			var got string
			switch rr := w.response.Answer[i].(type) {
			case *mdns.A:
				got = rr.A.String()
			case *mdns.AAAA:
				got = rr.AAAA.String()
			}
			if got != want || w.response.Answer[i].Header().Ttl != 10 {
				t.Fatalf("answer %d: got %v, want %s with TTL 10", i, w.response.Answer[i], want)
			}
		}
	}
}

func TestGamingExplicitRouteNeverFallsBackToSNI(t *testing.T) {
	rules, err := domain.NewStore([]domain.Rule{{
		Domain: "game.example", Mode: domain.ModeRoute,
		Route:           &domain.RoutePolicy{Protocol: "tcp_udp"},
		ConnectionModes: []string{"gaming"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	access := entitlement.NewStore(time.Minute)
	access.Replace(entitlement.Snapshot{Entitlements: []entitlement.Item{
		{ClientIP: "203.0.113.10", ConnectionMode: "gaming", DataLimitBytes: 2000, RemainingBytes: 1000, ExpiresAt: time.Now().Add(time.Hour)},
	}})
	agents := agentregistry.NewStore()
	agents.Upsert("sni-edge", "test", agentregistry.Capacity{SNI: 1})
	agents.SetDiagnostics("sni-edge", agentregistry.Diagnostics{SNIEnabled: true, GamingDynamicEnabled: true, AdvertisedIPs: []string{"198.51.100.30"}}, "")
	handler := NewHandler(NewResolver(nil), rules, allocation.NewStore(), access, 30, agents)
	for _, tc := range []struct {
		qtype uint16
		rcode int
	}{
		{mdns.TypeA, mdns.RcodeServerFailure},
		{mdns.TypeAAAA, mdns.RcodeServerFailure},
		{mdns.TypeHTTPS, mdns.RcodeSuccess},
		{mdns.TypeSVCB, mdns.RcodeSuccess},
		{mdns.TypeANY, mdns.RcodeSuccess},
	} {
		w := &memoryDNSWriter{clientIP: net.ParseIP("203.0.113.10")}
		q := new(mdns.Msg)
		q.SetQuestion("game.example.", tc.qtype)
		handler.ServeDNS(w, q)
		if w.response == nil || w.response.Rcode != tc.rcode || len(w.response.Answer) != 0 {
			t.Fatalf("qtype %d: unexpected response: %v", tc.qtype, w.response)
		}
	}
}

func TestBlockOverridesAllConnectionModes(t *testing.T) {
	rules, err := domain.NewStore([]domain.Rule{{
		Domain: "blocked.example", Mode: domain.ModeBlock,
		ConnectionModes: []string{"developer"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	access := entitlement.NewStore(time.Minute)
	access.Replace(entitlement.Snapshot{Entitlements: []entitlement.Item{
		{ClientIP: "203.0.113.10", ConnectionMode: "gaming", DataLimitBytes: 2000, RemainingBytes: 1000, ExpiresAt: time.Now().Add(time.Hour)},
		{ClientIP: "203.0.113.11", ConnectionMode: "developer", DataLimitBytes: 2000, RemainingBytes: 1000, ExpiresAt: time.Now().Add(time.Hour)},
	}})
	edge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("blocked query reached upstream")
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer edge.Close()
	resolver := NewResolver(nil)
	resolver.SetGamingEdges([]string{edge.URL}, "test-token")
	handler := NewHandler(resolver, rules, allocation.NewStore(), access, 30, agentregistry.NewStore())
	for _, client := range []string{"203.0.113.10", "203.0.113.11"} {
		for _, qtype := range []uint16{mdns.TypeA, mdns.TypeAAAA, mdns.TypeHTTPS, mdns.TypeSVCB, mdns.TypeANY, mdns.TypeTXT, mdns.TypeCNAME} {
			w := &memoryDNSWriter{clientIP: net.ParseIP(client)}
			q := new(mdns.Msg)
			q.SetQuestion("blocked.example.", qtype)
			handler.ServeDNS(w, q)
			if w.response == nil || w.response.Rcode != mdns.RcodeRefused || len(w.response.Answer) != 0 || len(w.response.Extra) != 0 {
				t.Fatalf("client %s qtype %d: expected empty REFUSED, got %v", client, qtype, w.response)
			}
		}
	}
}

func TestBlockedCNAMEAnswer(t *testing.T) {
	rules, err := domain.NewStore([]domain.Rule{{Domain: "blocked.example", Mode: domain.ModeBlock}})
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(NewResolver(nil), rules, allocation.NewStore(), entitlement.NewStore(time.Minute), 30, agentregistry.NewStore())
	for _, target := range []string{"blocked.example.", "BLOCKED.EXAMPLE.", "allowed.example."} {
		q := new(mdns.Msg)
		q.SetQuestion("alias.example.", mdns.TypeA)
		resp := new(mdns.Msg)
		resp.SetReply(q)
		resp.Answer = []mdns.RR{
			&mdns.CNAME{Hdr: mdns.RR_Header{Name: "alias.example.", Rrtype: mdns.TypeCNAME, Class: mdns.ClassINET, Ttl: 30}, Target: "middle.example."},
			&mdns.CNAME{Hdr: mdns.RR_Header{Name: "middle.example.", Rrtype: mdns.TypeCNAME, Class: mdns.ClassINET, Ttl: 30}, Target: target},
			&mdns.A{Hdr: mdns.RR_Header{Name: target, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 30}, A: net.ParseIP("192.0.2.10")},
		}
		w := &memoryDNSWriter{clientIP: net.ParseIP("203.0.113.10")}
		h.writeForwardedResponse(w, q, resp)
		if w.response == nil {
			t.Fatal("missing response")
		}
		if target == "allowed.example." {
			if w.response.Rcode != mdns.RcodeSuccess || len(w.response.Answer) != 3 {
				t.Fatalf("allowed alias changed: %v", w.response)
			}
		} else if w.response.Rcode != mdns.RcodeRefused || len(w.response.Answer) != 0 || len(w.response.Extra) != 0 {
			t.Fatalf("blocked alias leaked records: %v", w.response)
		}
	}
}


func TestPolicyAvailabilityFailsClosedAndRecovers(t *testing.T) {
	rules, err := domain.NewStore([]domain.Rule{
		{Domain: "blocked.example", Mode: domain.ModeBlock},
		{Domain: "allowed.example", Mode: domain.ModeSpecificIP, SpecificIP: "192.0.2.10"},
	})
	if err != nil {
		t.Fatal(err)
	}
	access := entitlement.NewStore(time.Minute)
	access.Replace(entitlement.Snapshot{Entitlements: []entitlement.Item{
		{ClientIP: "203.0.113.10", ConnectionMode: "gaming", DataLimitBytes: 2000, RemainingBytes: 1000, ExpiresAt: time.Now().Add(time.Hour)},
		{ClientIP: "203.0.113.11", ConnectionMode: "developer", DataLimitBytes: 2000, RemainingBytes: 1000, ExpiresAt: time.Now().Add(time.Hour)},
	}})
	edge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire, err := io.ReadAll(r.Body)
		var q mdns.Msg
		if err != nil || q.Unpack(wire) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		m := new(mdns.Msg)
		m.SetReply(&q)
		m.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: q.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 30}, A: net.ParseIP("192.0.2.10")}}
		payload, err := m.Pack()
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(payload)
	}))
	defer edge.Close()
	resolver := NewResolver(nil)
	resolver.SetGamingEdges([]string{edge.URL}, "test-token")
	agents := agentregistry.NewStore()
	agents.Upsert("test-edge", "test", agentregistry.Capacity{SNI: 1})
	agents.SetDiagnostics("test-edge", agentregistry.Diagnostics{SNIEnabled: true, GamingDynamicEnabled: true, AdvertisedIPs: []string{"198.51.100.30"}}, "")
	h := NewHandler(resolver, rules, allocation.NewStore(), access, 30, agents)
	available := false
	h.SetPolicyAvailability(func() bool { return available })
	check := func(ip, name string, want int) *mdns.Msg {
		t.Helper()
		w := &memoryDNSWriter{clientIP: net.ParseIP(ip)}
		q := new(mdns.Msg)
		q.SetQuestion(name, mdns.TypeA)
		h.ServeDNS(w, q)
		if w.response == nil || w.response.Rcode != want {
			t.Fatalf("%s %s: got %v, want rcode %d", ip, name, w.response, want)
		}
		if want != mdns.RcodeSuccess && (len(w.response.Answer) != 0 || len(w.response.Extra) != 0) {
			t.Fatal("denied response leaked records")
		}
		return w.response
	}
	for _, ip := range []string{"203.0.113.10", "203.0.113.11"} {
		check(ip, "allowed.example.", mdns.RcodeServerFailure)
		check(ip, "blocked.example.", mdns.RcodeServerFailure)
	}
	check("203.0.113.12", "allowed.example.", mdns.RcodeRefused)
	available = true
	for _, ip := range []string{"203.0.113.10", "203.0.113.11"} {
		check(ip, "blocked.example.", mdns.RcodeRefused)
	}
	if resp := check("203.0.113.11", "allowed.example.", mdns.RcodeSuccess); len(resp.Answer) != 1 {
		t.Fatal("developer resolution did not recover")
	}
	resp := check("203.0.113.10", "allowed.example.", mdns.RcodeSuccess)
	if len(resp.Answer) != 1 {
		t.Fatalf("gaming resolution did not recover: %v", resp.Answer)
	}
	answer, ok := resp.Answer[0].(*mdns.A)
	if !ok || answer.A.String() != "198.51.100.30" {
		t.Fatalf("gaming recovery must return edge address: %v", resp.Answer)
	}
}
