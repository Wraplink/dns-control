package dns

import (
	"context"
	"net"
	"strings"
	"testing"

	mdns "github.com/miekg/dns"
)

func TestResolverRetriesTruncatedUDPOverTCP(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	packet, err := net.ListenPacket("udp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()

	record, err := mdns.NewRR("_service._tcp.example. 60 IN SRV 1 2 443 target.example.")
	if err != nil {
		t.Fatal(err)
	}
	address, err := mdns.NewRR("target.example. 60 IN A 192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	extra := &mdns.TXT{
		Hdr: mdns.RR_Header{Name: "target.example.", Rrtype: mdns.TypeTXT, Class: mdns.ClassINET, Ttl: 60},
		Txt: []string{strings.Repeat("a", 250), strings.Repeat("b", 250)},
	}
	handler := mdns.HandlerFunc(func(w mdns.ResponseWriter, query *mdns.Msg) {
		reply := new(mdns.Msg).SetReply(query)
		reply.RecursionAvailable = true
		if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
			reply.Truncated = true
		} else {
			reply.Answer = []mdns.RR{record}
			reply.Extra = []mdns.RR{address, extra}
		}
		_ = w.WriteMsg(reply)
	})
	for _, server := range []*mdns.Server{
		{Listener: listener, Handler: handler},
		{PacketConn: packet, Handler: handler},
	} {
		ready := make(chan struct{})
		server.NotifyStartedFunc = func() { close(ready) }
		go func() { _ = server.ActivateAndServe() }()
		<-ready
		defer server.Shutdown()
	}

	req := new(mdns.Msg).SetQuestion(record.Header().Name, mdns.TypeSRV)
	reply, err := NewResolver([]string{listener.Addr().String()}).ResolveContext(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if reply.Truncated || !reply.RecursionAvailable || len(reply.Answer) != 1 ||
		reply.Answer[0].String() != record.String() || len(reply.Extra) != 2 ||
		reply.Extra[0].String() != address.String() {
		t.Fatalf("unexpected DNS response: %s", reply)
	}
	for _, size := range []uint16{512, 1232} {
		clientQuery := req.Copy().SetEdns0(size, false)
		writer := &memoryDNSWriter{clientIP: net.IPv4(127, 0, 0, 1)}
		NewHandler(NewResolver([]string{listener.Addr().String()}), nil, nil, nil, 30).
			handleNormal(writer, clientQuery, "gaming")
		response := writer.response
		if response == nil || response.Truncated != (size == 512) || len(response.Answer) != 1 {
			t.Fatalf("unexpected UDP response for size %d: %v", size, response)
		}
	}
}
