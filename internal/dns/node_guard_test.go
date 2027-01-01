package dns

import (
	mdns "github.com/miekg/dns"
	"testing"
	"time"
)

type capturedPolicy struct {
	mdns.ResponseWriter
	code int
}

func (c *capturedPolicy) WriteMsg(m *mdns.Msg) error { c.code = m.Rcode; return nil }
func TestNodeGuard(t *testing.T) {
	g := new(NodeGuard)
	c := new(capturedPolicy)
	req := new(mdns.Msg).SetQuestion("example.org.", mdns.TypeA)
	w := guardWriter{c, g, req}
	for _, record := range []string{"example.org. 30 IN A 192.0.2.4", "example.org. 30 IN AAAA 2001:db8::4"} {
		rr, err := mdns.NewRR(record)
		if err != nil {
			t.Fatal(err)
		}
		m := new(mdns.Msg).SetReply(req)
		m.Answer = []mdns.RR{rr}
		for _, tc := range []struct {
			disabled bool
			ips      []string
			age      time.Duration
			code     int
		}{{true, nil, time.Minute, 2}, {false, nil, -time.Second, 2}, {false, []string{"192.0.2.4", "2001:db8::4"}, time.Minute, 2}, {false, nil, time.Minute, 0}} {
			g.Update(tc.disabled, tc.ips, tc.age)
			w.WriteMsg(m)
			if c.code != tc.code {
				t.Fatal(record, c.code)
			}
		}
	}
}
