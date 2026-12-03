package dns

import (
	"net"
	"testing"

	mdns "github.com/miekg/dns"
)

func TestResolverRotatesUpstreams(t *testing.T) {
	first := serveRoundRobinUpstream(t, net.IPv4(192, 0, 2, 1))
	second := serveRoundRobinUpstream(t, net.IPv4(192, 0, 2, 2))
	query := new(mdns.Msg)
	query.SetQuestion("example.test.", mdns.TypeA)

	for _, tc := range []struct {
		name      string
		upstreams []string
		want      []string
	}{
		{"rotation", []string{first, second}, []string{"192.0.2.1", "192.0.2.2", "192.0.2.1"}},
		{"failover", []string{"invalid-address", second}, []string{"192.0.2.2", "192.0.2.2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolver := NewResolver(tc.upstreams)
			for index, want := range tc.want {
				reply, err := resolver.Resolve(query)
				if err != nil {
					t.Fatalf("query %d: %v", index, err)
				}
				if len(reply.Answer) != 1 {
					t.Fatalf("query %d: got %d answers, want 1", index, len(reply.Answer))
				}
				answer, ok := reply.Answer[0].(*mdns.A)
				if !ok || answer.A.String() != want {
					t.Fatalf("query %d: got %v, want %s", index, reply.Answer[0], want)
				}
			}
		})
	}
}

func serveRoundRobinUpstream(t *testing.T, address net.IP) string {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	server := &mdns.Server{
		PacketConn:        conn,
		NotifyStartedFunc: func() { close(started) },
		Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, query *mdns.Msg) {
			reply := new(mdns.Msg)
			reply.SetReply(query)
			reply.Answer = []mdns.RR{&mdns.A{
				Hdr: mdns.RR_Header{Name: query.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET},
				A:   address,
			}}
			_ = w.WriteMsg(reply)
		}),
	}
	go func() { _ = server.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = server.Shutdown() })
	return conn.LocalAddr().String()
}
