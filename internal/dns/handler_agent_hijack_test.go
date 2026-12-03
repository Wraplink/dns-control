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

func TestHijackUsesAgentReply(t *testing.T) {
	makeRecord := func(s string) mdns.RR {
		t.Helper()
		record, err := mdns.NewRR(s)
		if err != nil {
			t.Fatal(err)
		}
		return record
	}
	alias := makeRecord("gaming.example. 60 IN CNAME origin.example.")
	address := makeRecord("origin.example. 60 IN A 192.0.2.1")
	ipv6 := makeRecord("origin.example. 60 IN AAAA 2001:db8::1")
	https := makeRecord("origin.example. 60 IN HTTPS 1 . alpn=h2")
	authority := makeRecord("example. 60 IN NS ns.example.")
	glue := makeRecord("ns.example. 60 IN A 192.0.2.53")
	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire, err := io.ReadAll(r.Body)
		var query mdns.Msg
		if err != nil || query.Unpack(wire) != nil || len(query.Question) != 1 {
			http.Error(w, "bad fixture request", http.StatusBadRequest)
			return
		}
		record := map[uint16]mdns.RR{mdns.TypeA: address, mdns.TypeAAAA: ipv6, mdns.TypeHTTPS: https}[query.Question[0].Qtype]
		reply := new(mdns.Msg).SetReply(&query)
		reply.RecursionAvailable = true
		reply.AuthenticatedData = true
		reply.Answer = []mdns.RR{alias, record}
		reply.Ns = []mdns.RR{authority}
		reply.Extra = []mdns.RR{glue}
		wire, err = reply.Pack()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(wire)
	}))
	defer agent.Close()

	resolver := NewResolver(nil)
	resolver.SetOriginAgent(agent.URL, "token")
	rules, err := domain.NewStore([]domain.Rule{{Domain: "gaming.example", Mode: domain.ModeHijack}})
	if err != nil {
		t.Fatal(err)
	}
	allocations := allocation.NewStore()
	allocations.EnsurePending("gaming.example", allocation.TypeSNI)
	leases := allocations.Poll("edge", 1, 0)
	if len(leases) != 1 || !allocations.ActivateWithGeneration(leases[0].ID, "edge", "198.51.100.10", "gaming.example", "", 0, "2001:db8::10") {
		t.Fatal("could not activate SNI lease")
	}
	agents := agentregistry.NewStore()
	agents.Upsert("edge", "test", agentregistry.Capacity{SNI: 1})
	handler := NewHandler(resolver, rules, allocations, nil, 30, agents)
	for _, record := range []mdns.RR{makeRecord("origin.example. 30 IN A 198.51.100.10"), makeRecord("origin.example. 30 IN AAAA 2001:db8::10"), https} {
		qtype := record.Header().Rrtype
		query := new(mdns.Msg).SetQuestion("gaming.example.", qtype)
		writer := &memoryDNSWriter{clientIP: net.IPv4(127, 0, 0, 1)}
		handler.ServeDNS(writer, query)
		reply := writer.response
		if reply == nil || reply.Rcode != mdns.RcodeSuccess || !reply.RecursionAvailable ||
			reply.AuthenticatedData != (qtype == mdns.TypeHTTPS) || len(reply.Answer) != 2 ||
			reply.Answer[0].String() != alias.String() || reply.Answer[1].String() != record.String() ||
			len(reply.Ns) != 1 || reply.Ns[0].String() != authority.String() ||
			len(reply.Extra) != 1 || reply.Extra[0].String() != glue.String() {
			t.Errorf("type %d returned unexpected reply: %v", qtype, reply)
		}
	}
}
