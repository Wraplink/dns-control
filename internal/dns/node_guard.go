package dns

import (
	mdns "github.com/miekg/dns"
	"net/netip"
	"sync/atomic"
	"time"
)

type nodePolicy struct {
	disabled bool
	excluded map[string]bool
	until    time.Time
	blocked  map[netip.Addr]bool
}
type NodeGuard struct{ policy atomic.Pointer[nodePolicy] }

func (g *NodeGuard) Update(disabled bool, ips []string, age time.Duration, ids ...string) {
	p := &nodePolicy{disabled, map[string]bool{}, time.Now().Add(age), map[netip.Addr]bool{}}
	for _, id := range ids {
		p.excluded[id] = true
	}
	for _, ip := range ips {
		if a, e := netip.ParseAddr(ip); e == nil {
			p.blocked[a.Unmap()] = true
		}
	}
	g.policy.Store(p)
}

type guardWriter struct {
	mdns.ResponseWriter
	guard *NodeGuard
	req   *mdns.Msg
}

func (w guardWriter) WriteMsg(m *mdns.Msg) error {
	p := w.guard.policy.Load()
	deny := p == nil || p.disabled || !time.Now().Before(p.until)
	for _, section := range [][]mdns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range section {
			var ip []byte
			switch r := rr.(type) {
			case *mdns.A:
				ip = r.A
			case *mdns.AAAA:
				ip = r.AAAA
			default:
				continue
			}
			if a, ok := netip.AddrFromSlice(ip); ok && p != nil && p.blocked[a.Unmap()] {
				deny = true
			}
		}
	}
	if deny {
		return w.ResponseWriter.WriteMsg(new(mdns.Msg).SetRcode(w.req, mdns.RcodeServerFailure))
	}
	return w.ResponseWriter.WriteMsg(m)
}

func (g *NodeGuard) Excluded(id string) bool {
	if g == nil {
		return false
	}
	p := g.policy.Load()
	return p == nil || !time.Now().Before(p.until) || p.excluded[id]
}

func probeFrom(w mdns.ResponseWriter) (*probeWriter, bool) {
	if wrapped, ok := w.(guardWriter); ok {
		w = wrapped.ResponseWriter
	}
	p, ok := w.(*probeWriter)
	return p, ok
}
func (w guardWriter) SetResolutionMode(mode string) { setResolutionMode(w.ResponseWriter, mode) }
