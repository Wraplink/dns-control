package dns

import (
	mdns "github.com/miekg/dns"
	"net/netip"
)

func refuse(w mdns.ResponseWriter, req *mdns.Msg) {
	setResolutionMode(w, "block")
	_ = w.WriteMsg(new(mdns.Msg).SetRcode(req, mdns.RcodeRefused))
}

// Keep the original question and follow only aliases rooted at the restricted
// endpoint. Never forward provider HTTPS/SVCB hints or unrelated addresses.
func (h *Handler) restricted(w mdns.ResponseWriter, req *mdns.Msg, mode, target string) {
	setResolutionMode(w, "restricted")
	q := req.Question[0]
	out := new(mdns.Msg).SetReply(req)
	out.RecursionAvailable = true
	target = mdns.Fqdn(target)
	if q.Qtype != mdns.TypeA && q.Qtype != mdns.TypeAAAA && q.Qtype != mdns.TypeCNAME {
		_ = w.WriteMsg(out)
		return
	}
	out.Answer = []mdns.RR{&mdns.CNAME{Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeCNAME, Class: q.Qclass, Ttl: 30}, Target: target}}
	if q.Qtype == mdns.TypeCNAME {
		h.writeForwardedResponse(w, req, out, mode)
		return
	}
	if h.resolver == nil {
		h.serverFailure(w, req)
		return
	}
	query := new(mdns.Msg).SetQuestion(target, q.Qtype)
	resp, e := h.resolver.Resolve(query)
	if e != nil || resp == nil || resp.Rcode != mdns.RcodeSuccess || resp.Truncated {
		h.serverFailure(w, req)
		return
	}
	if h.denyBlockedAlias(w, req, resp, mode) {
		return
	}
	owner := mdns.CanonicalName(target)
	seen := map[string]bool{}
	for {
		if seen[owner] || len(seen) >= 12 {
			h.serverFailure(w, req)
			return
		}
		seen[owner] = true
		next := ""
		for _, rr := range resp.Answer {
			if mdns.CanonicalName(rr.Header().Name) != owner || rr.Header().Class != mdns.ClassINET {
				continue
			}
			if c, ok := rr.(*mdns.CNAME); ok {
				if next != "" {
					h.serverFailure(w, req)
					return
				}
				next = mdns.CanonicalName(c.Target)
				copy := mdns.Copy(c)
				copy.Header().Ttl = min(copy.Header().Ttl, 30)
				out.Answer = append(out.Answer, copy)
			}
		}
		if next == "" {
			break
		}
		owner = next
	}
	for _, rr := range resp.Answer {
		if rr.Header().Rrtype != q.Qtype || mdns.CanonicalName(rr.Header().Name) != owner || rr.Header().Class != mdns.ClassINET {
			continue
		}
		var ip netip.Addr
		switch v := rr.(type) {
		case *mdns.A:
			ip, _ = netip.AddrFromSlice(v.A)
		case *mdns.AAAA:
			ip, _ = netip.AddrFromSlice(v.AAAA)
		}
		ip = ip.Unmap()
		if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is4() != (q.Qtype == mdns.TypeA) {
			h.serverFailure(w, req)
			return
		}
		copy := mdns.Copy(rr)
		copy.Header().Ttl = min(copy.Header().Ttl, 30)
		out.Answer = append(out.Answer, copy)
	}
	h.writeForwardedResponse(w, req, out, mode)
}
