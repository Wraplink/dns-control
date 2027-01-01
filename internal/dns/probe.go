package dns

import (
	"context"
	"net"

	mdns "github.com/miekg/dns"
)

// A probe runs through the real policy path without refreshing client activity.
// Only a probe carries diagnostic state. Never retain query history or raw URLs.
type probeWriter struct {
	mdns.ResponseWriter
	ip     net.IP
	fields map[string]any
}

func (p *probeWriter) RemoteAddr() net.Addr          { return &net.TCPAddr{IP: p.ip} }
func (p *probeWriter) SetResolutionMode(mode string) { p.fields["resolution_mode"] = mode }
func (p *probeWriter) WriteMsg(m *mdns.Msg) error {
	p.fields["rcode"] = mdns.RcodeToString[m.Rcode]
	ips := []string{}
	for _, rr := range m.Answer {
		switch a := rr.(type) {
		case *mdns.A:
			ips = append(ips, a.A.String())
		case *mdns.AAAA:
			ips = append(ips, a.AAAA.String())
		}
	}
	p.fields["addresses"] = ips
	if p.fields["reason"] == nil {
		switch m.Rcode {
		case mdns.RcodeRefused:
			p.fields["reason"] = "blocked by policy or protection"
		case mdns.RcodeServerFailure:
			p.fields["reason"] = "resolution, protection or route unavailable"
		}
	}
	return nil
}

type probeKey struct{}

func probeContext(w mdns.ResponseWriter) context.Context {
	if p, ok := probeFrom(w); ok {
		return context.WithValue(context.Background(), probeKey{}, p)
	}
	return context.Background()
}

func note(w mdns.ResponseWriter, key string, value any) {
	if p, ok := probeFrom(w); ok {
		p.fields[key] = value
	}
}

// Probe simulates a client query with normal entitlement enforcement.
func (h *Handler) Probe(ip net.IP, name string, qtype uint16) map[string]any {
	p := &probeWriter{ip: ip, fields: map[string]any{"strategy": h.domains.GamingStrategy(), "allocation_revision": h.allocations.Revision(), "resolution_mode": "undecided"}}
	probe := NewHandler(h.resolver, h.domains, h.allocations, h.entitlements, h.ttl, h.agents)
	probe.SelectEdge = h.SelectEdge
	probe.Guard = h.Guard
	probe.agentMaxAge = h.agentMaxAge
	probe.policiesAvailable = h.policiesAvailable
	probe.ServeDNS(p, new(mdns.Msg).SetQuestion(mdns.Fqdn(name), qtype))
	return p.fields
}
