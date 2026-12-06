package dns

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	mdns "github.com/miekg/dns"

	"github.com/wraplink/dns-control/internal/agentregistry"
	"github.com/wraplink/dns-control/internal/allocation"
	"github.com/wraplink/dns-control/internal/domain"
)

func TestHijackAnswersOnlyWithEdgeIPv6(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		input, err := io.ReadAll(r.Body)
		var query mdns.Msg
		if err != nil || query.Unpack(input) != nil || len(query.Question) != 1 {
			t.Error("invalid origin query")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reply := new(mdns.Msg).SetReply(&query)
		if query.Question[0].Name == "dual.example." && query.Question[0].Qtype == mdns.TypeA {
			reply.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: "dual.example.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}, A: net.ParseIP("192.0.2.99")}}
		}
		if query.Question[0].Name == "alias.example." && query.Question[0].Qtype == mdns.TypeAAAA {
			reply.Answer = []mdns.RR{&mdns.CNAME{Hdr: mdns.RR_Header{Name: "alias.example.", Rrtype: mdns.TypeCNAME, Class: mdns.ClassINET, Ttl: 60}, Target: "terminal.example."}}
		}
		if query.Question[0].Name == "dual.example." && query.Question[0].Qtype == mdns.TypeAAAA {
			reply.Answer = []mdns.RR{&mdns.AAAA{
				Hdr:  mdns.RR_Header{Name: "dual.example.", Rrtype: mdns.TypeAAAA, Class: mdns.ClassINET, Ttl: 10},
				AAAA: net.ParseIP("2001:db8::99"),
			}}
		}
		wire, err := reply.Pack()
		if err != nil {
			t.Errorf("pack origin response: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(wire)
	}))
	defer origin.Close()

	rules := []domain.Rule{{Domain: "dual.example", Mode: domain.ModeHijack}, {Domain: "v4.example", Mode: domain.ModeHijack}, {Domain: "alias.example", Mode: domain.ModeHijack}}
	domains, err := domain.NewStore(rules)
	if err != nil {
		t.Fatal(err)
	}
	leases := allocation.NewStore()
	leases.ReconcilePolicies(rules)
	for _, lease := range leases.Poll("edge", 3, 0) {
		if !leases.ActivateWithGeneration(lease.ID, "edge", "192.0.2.10", lease.Domain, "", 0, "2001:db8::10") {
			t.Fatal("activate SNI lease")
		}
	}
	agents := agentregistry.NewStore()
	agents.Upsert("edge", "", agentregistry.Capacity{SNI: 3})
	resolver := NewResolver(nil)
	resolver.SetOriginAgent(origin.URL, "token")
	handler := NewHandler(resolver, domains, leases, nil, 30, agents)
	for _, tc := range []struct {
		name   string
		qtype  uint16
		answer string
	}{
		{"dual.example.", mdns.TypeAAAA, "dual.example.\t10\tIN\tAAAA\t2001:db8::10"},
		{"dual.example.", mdns.TypeA, "dual.example.\t30\tIN\tA\t192.0.2.10"},
		{"v4.example.", mdns.TypeAAAA, "v4.example.\t30\tIN\tAAAA\t2001:db8::10"},
	} {
		req := new(mdns.Msg).SetQuestion(tc.name, tc.qtype)
		writer := &capturingDNSWriter{}
		handler.ServeDNS(writer, req)
		if writer.response == nil || writer.response.Rcode != mdns.RcodeSuccess {
			t.Fatalf("unexpected reply for %s/%d: %v", tc.name, tc.qtype, writer.response)
		}
		got := writer.response.Answer
		if tc.answer == "" && len(got) != 0 || tc.answer != "" && (len(got) != 1 || got[0].String() != tc.answer) {
			t.Fatalf("unexpected answer for %s/%d: %v", tc.name, tc.qtype, got)
		}
	}
	req := new(mdns.Msg).SetQuestion("alias.example.", mdns.TypeAAAA)
	writer := &capturingDNSWriter{}
	handler.ServeDNS(writer, req)
	if writer.response == nil || writer.response.Rcode != mdns.RcodeSuccess || len(writer.response.Answer) != 2 {
		t.Fatalf("expected CNAME and synthesized AAAA, got %v", writer.response)
	}
	alias, ok := writer.response.Answer[0].(*mdns.CNAME)
	if !ok || alias.Target != "terminal.example." {
		t.Fatalf("expected preserved CNAME, got %v", writer.response.Answer)
	}
	record, ok := writer.response.Answer[1].(*mdns.AAAA)
	if !ok || record.Hdr.Name != alias.Target || !record.AAAA.Equal(net.ParseIP("2001:db8::10")) {
		t.Fatalf("expected synthesized terminal AAAA, got %v", writer.response.Answer)
	}
}

func TestFullRoutePublishesAcknowledgedIPv6(t *testing.T) {
	rules := []domain.Rule{{
		Domain: "route.example", Mode: domain.ModeRoute,
		Route:      &domain.RoutePolicy{DestinationIP: "2001:db8::99", Protocol: "tcp_udp"},
		Assignment: &domain.RouteAssignment{AgentID: "edge", PublicIP: "2001:db8::10", Generation: 1},
	}}
	domains, err := domain.NewStore(rules)
	if err != nil {
		t.Fatal(err)
	}
	leases := allocation.NewStore()
	leases.ReconcilePolicies(rules)
	pending := leases.Poll("edge", 0, 1)
	if len(pending) != 1 || !leases.ActivateWithGeneration(pending[0].ID, "edge", "2001:db8::10", "", "route", 1) {
		t.Fatalf("failed to activate IPv6 route: %+v", pending)
	}
	agents := agentregistry.NewStore()
	agents.Upsert("edge", "", agentregistry.Capacity{Route: 1})
	handler := NewHandler(nil, domains, leases, nil, 30, agents)
	writer := &capturingDNSWriter{}
	handler.ServeDNS(writer, new(mdns.Msg).SetQuestion("route.example.", mdns.TypeAAAA))
	if writer.response == nil || len(writer.response.Answer) != 1 {
		t.Fatalf("expected one AAAA record, got %v", writer.response)
	}
	record, ok := writer.response.Answer[0].(*mdns.AAAA)
	if !ok || !record.AAAA.Equal(net.ParseIP("2001:db8::10")) {
		t.Fatalf("expected the edge IPv6 address, got %v", writer.response.Answer)
	}
}
