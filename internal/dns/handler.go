package dns

import (
	"context"
	"fmt"
	"github.com/wraplink/dns-control/internal/protection"
	"log"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/wraplink/dns-control/internal/agentregistry"
	"github.com/wraplink/dns-control/internal/allocation"
	"github.com/wraplink/dns-control/internal/domain"
	"github.com/wraplink/dns-control/internal/entitlement"
)

type Handler struct {
	Guard                *NodeGuard
	SelectEdge           edgeSelector
	bindings             bindingCache
	ObserveActivity      func(string, time.Time)
	resolver             *Resolver
	agents               *agentregistry.Store
	domains              *domain.Store
	allocations          *allocation.Store
	entitlements         *entitlement.Store
	gamingNext           atomic.Uint64
	ttl                  uint32
	agentMaxAge          time.Duration
	allowLoopbackQueries bool
	policiesAvailable    func() bool
}

func NewHandler(
	resolver *Resolver,
	domains *domain.Store,
	allocations *allocation.Store,
	entitlements *entitlement.Store,
	ttl uint32,
	agents ...*agentregistry.Store,
) *Handler {
	h := &Handler{
		resolver:     resolver,
		domains:      domains,
		allocations:  allocations,
		entitlements: entitlements,
		ttl:          ttl,
		agentMaxAge:  30 * time.Second,
	}
	if len(agents) > 0 {
		h.agents = agents[0]
	}
	return h
}

// SetAllowLoopbackQueries permits local DNS diagnostics without bypassing external client authorization.
func (h *Handler) SetAllowLoopbackQueries(enabled bool) {
	h.allowLoopbackQueries = enabled
}

// SetPolicyAvailability installs the authoritative policy freshness guard before serving.
func (h *Handler) SetPolicyAvailability(available func() bool) {
	h.policiesAvailable = available
}

func (h *Handler) ServeDNS(
	w mdns.ResponseWriter,
	req *mdns.Msg,
) {
	if req == nil || len(req.Question) == 0 {
		h.serverFailure(w, req)
		return
	}

	if h.Guard != nil {
		w = guardWriter{w, h.Guard, req}
	}
	// Authorize the packet source and select its mode from the same snapshot.
	var clientAccess entitlement.Item
	enforceAccess := h.entitlements != nil && !(h.allowLoopbackQueries && isLoopbackDNSClient(w))
	if enforceAccess {
		var allowed bool
		clientAccess, allowed = h.entitlements.Get(responseWriterIP(w))
		if !allowed {
			note(w, "reason", "no fresh eligible entitlement for source IP")
			setResolutionMode(w, "refused")
			resp := new(mdns.Msg)
			resp.SetRcode(req, mdns.RcodeRefused)
			_ = w.WriteMsg(resp)
			return
		}
	}

	if h.policiesAvailable != nil && !h.policiesAvailable() {
		note(w, "reason", "policy sync unavailable")
		setResolutionMode(w, "policy_unavailable")
		h.serverFailure(w, req)
		return
	}

	question := req.Question[0]
	domainName := normalizeDomain(question.Name)
	mode := ""
	if enforceAccess {
		mode = clientAccess.ConnectionMode
	}
	if mode == "gaming" && (len(req.Question) != 1 || question.Qclass != mdns.ClassINET) {
		h.serverFailure(w, req)
		return
	}
	rule, matched, dynamic, settings := h.domains.LookupEdge(domainName, mode)
	choice := edgeRequest{clientAccess, settings, domainName}
	if choice.aware() && (dynamic || (matched && rule.Mode == domain.ModeHijack)) {
		defer choice.finish(time.Now())
	}

	if p, ok := probeFrom(w); ok {
		p.fields["connection_mode"] = mode
		if matched {
			p.fields["policy"] = rule.Mode
			p.fields["domain"] = rule.Domain
			p.fields["scope"] = rule.ConnectionModes
		}
	}
	// Applicable blocks precede mode-specific routing.
	if h.domains.IsBlockedForMode(domainName, mode) {
		setResolutionMode(w, string(domain.ModeBlock))
		resp := new(mdns.Msg)
		resp.SetRcode(req, mdns.RcodeRefused)
		_ = w.WriteMsg(resp)
		return
	}

	state := protection.Current()
	if state.Active(mode) {
		if len(req.Question) != 1 {
			refuse(w, req)
			return
		}
		// Service labels (_tcp, _acme-challenge) are not IDNA host labels.
		name := domainName
		for strings.HasPrefix(name, "_") {
			_, name, _ = strings.Cut(name, ".")
		}
		var result protection.Result
		if strings.Contains(name, ".") {
			result = state.Check(mode, name)
		} else if !state.Ready(mode) {
			result.Unavailable = true
		}
		if name != domainName && result.Target != "" {
			result.Target = ""
		}
		protection.Record(result)
		if result.Unavailable {
			h.serverFailure(w, req)
			return
		}
		if result.Deny {
			refuse(w, req)
			return
		}
		if result.Target != "" {
			if h.domains.IsBlockedForMode(result.Target, mode) {
				refuse(w, req)
				return
			}
			if enforceAccess && mode != "proxy" && h.ObserveActivity != nil {
				h.ObserveActivity(clientAccess.EntitlementID, time.Now().UTC())
			}
			h.restricted(w, req, mode, result.Target)
			return
		}
	}
	if enforceAccess && mode != "proxy" && h.ObserveActivity != nil {
		h.ObserveActivity(clientAccess.EntitlementID, time.Now().UTC())
	}
	if enforceAccess && dynamic {
		setResolutionMode(w, "gaming")
		h.handleGaming(w, req, choice)
		return
	}

	if !matched || rule.Mode == domain.ModeNormal {
		setResolutionMode(w, "normal")
		h.handleNormal(w, req, mode)
		return
	}

	setResolutionMode(w, string(rule.Mode))
	if mode == "gaming" && (question.Qtype == mdns.TypeHTTPS || question.Qtype == mdns.TypeSVCB || question.Qtype == mdns.TypeANY) {
		h.writeAddressResponse(w, req, nil)
		return
	}
	switch rule.Mode {
	case domain.ModeBlock:
		resp := new(mdns.Msg)
		resp.SetRcode(req, mdns.RcodeRefused)
		_ = w.WriteMsg(resp)
	case domain.ModeHijack:
		h.handleHijack(w, req, rule.Domain, mode, choice)
	case domain.ModeRoute:
		h.handleRoute(w, req, rule.Domain)
	case domain.ModeSpecificIP:
		h.handleSpecificIP(w, req, rule.SpecificIP, mode)
	default:
		setResolutionMode(w, "normal")
		log.Printf(
			"dns: unsupported mode=%q domain=%q",
			rule.Mode,
			domainName,
		)
		h.handleNormal(w, req, mode)
	}
}

// handleGaming synthesizes shared SNI edge addresses for address queries.
// Explicit normal and block rules are handled separately by ServeDNS.
func (h *Handler) handleGaming(w mdns.ResponseWriter, req *mdns.Msg, choice edgeRequest) {
	const mode = "gaming"
	q := req.Question[0]
	if len(req.Question) != 1 || q.Qclass != mdns.ClassINET {
		h.serverFailure(w, req)
		return
	}
	switch q.Qtype {
	case mdns.TypeHTTPS, mdns.TypeSVCB, mdns.TypeANY:
		h.writeAddressResponse(w, req, nil)
		return
	case mdns.TypeA, mdns.TypeAAAA:
	default:
		if h.resolver == nil {
			h.serverFailure(w, req)
			return
		}
		ctx, cancel := context.WithTimeout(probeContext(w), 5*time.Second)
		defer cancel()
		resp, err := h.resolver.ResolveGaming(ctx, req)
		if err != nil {
			h.serverFailure(w, req)
			return
		}
		if h.denyBlockedAlias(w, req, resp, mode) {
			return
		}
		if choice.aware() {
			if !h.currentAliasContext(w, choice) {
				h.serverFailure(w, req)
				return
			}
			// A non-address query can install a CNAME in a client cache too.
			// Preserve the ordinary proof and hint filters below.
			resp.Authoritative = false
			if q.Qtype == mdns.TypeCNAME || slices.ContainsFunc(resp.Answer, func(rr mdns.RR) bool { return rr.Header().Rrtype == mdns.TypeCNAME }) {
				resp.Answer = nil
				resp.Extra = nil
				resp.Ns = slices.DeleteFunc(resp.Ns, func(rr mdns.RR) bool { return rr.Header().Rrtype != mdns.TypeSOA })
			}
		}
		// Remove address glue and service hints that could bypass edge routing.
		filter := func(rr mdns.RR) bool {
			switch rr.Header().Rrtype {
			case mdns.TypeCNAME:
				return choice.aware()
			case mdns.TypeA, mdns.TypeAAAA, mdns.TypeHTTPS, mdns.TypeSVCB, mdns.TypeRRSIG, mdns.TypeNSEC, mdns.TypeNSEC3:
				return true
			}
			return false
		}
		resp.Answer = slices.DeleteFunc(resp.Answer, filter)
		resp.Ns = slices.DeleteFunc(resp.Ns, filter)
		resp.Extra = slices.DeleteFunc(resp.Extra, filter)
		resp.AuthenticatedData = false
		h.writeForwardedResponse(w, req, resp, mode)
		return
	}
	if h.resolver == nil || h.agents == nil {
		h.serverFailure(w, req)
		return
	}
	ctx, cancel := context.WithTimeout(h.originContext(w, choice, ""), 5*time.Second)
	defer cancel()
	origin, err := h.resolver.ResolveGaming(ctx, req)
	if err != nil {
		h.serverFailure(w, req)
		return
	}
	if h.denyBlockedAlias(w, req, origin, mode) {
		return
	}
	answerTTL, valid := h.chainTTL(w, req, origin, choice, min(h.ttl, uint32(10)))
	if !valid {
		return
	}
	if origin.Rcode != mdns.RcodeSuccess {
		resp := new(mdns.Msg)
		resp.SetRcode(req, origin.Rcode)
		h.writeForwardedResponse(w, req, resp, mode)
		return
	}
	// Do not invent addresses for nonexistent or addressless names.
	hasAddress := func(msg *mdns.Msg, question mdns.Question) bool {
		name := mdns.CanonicalName(question.Name)
		visited := make(map[string]bool)
		for !visited[name] {
			visited[name] = true
			next := ""
			for _, rr := range msg.Answer {
				if mdns.CanonicalName(rr.Header().Name) != name || rr.Header().Class != question.Qclass {
					continue
				}
				switch record := rr.(type) {
				case *mdns.A:
					if question.Qtype == mdns.TypeA && record.A.To4() != nil {
						return true
					}
				case *mdns.AAAA:
					if question.Qtype == mdns.TypeAAAA && record.AAAA.To16() != nil && record.AAAA.To4() == nil {
						return true
					}
				case *mdns.CNAME:
					next = mdns.CanonicalName(record.Target)
				}
			}
			if next == "" {
				return false
			}
			name = next
		}
		return false
	}
	if !hasAddress(origin, q) {
		alternate := req.Copy()
		if q.Qtype == mdns.TypeAAAA {
			alternate.Question[0].Qtype = mdns.TypeA
		} else {
			alternate.Question[0].Qtype = mdns.TypeAAAA
		}
		other, err := h.resolver.ResolveGaming(ctx, alternate)
		if err != nil {
			h.serverFailure(w, req)
			return
		}
		if h.denyBlockedAlias(w, req, other, mode) {
			return
		}
		answerTTL, valid = h.chainTTL(w, alternate, other, choice, answerTTL)
		if !valid {
			return
		}
		if other.Rcode != mdns.RcodeSuccess || !hasAddress(other, alternate.Question[0]) {
			h.writeAddressResponse(w, req, nil)
			return
		}
	}
	if choice.settings.Enabled {
		ip, ok := h.edgeAddress(w, choice, "", q.Qtype)
		if !ok || !h.currentAliasContext(w, choice) {
			h.serverFailure(w, req)
			return
		}
		h.writeAddressResponseTTL(w, req, ip, answerTTL)
		return
	}
	var ips []net.IP
	seen := make(map[string]bool)
	for _, agent := range h.agents.List() {
		if !agent.Diagnostics.SNIEnabled || !agent.Diagnostics.GamingDynamicEnabled || !h.healthyAgent(agent.ID, allocation.TypeSNI) {
			continue
		}
		for _, address := range agent.Diagnostics.AdvertisedIPs {
			ip := net.ParseIP(address)
			if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || (ip.To4() != nil) != (q.Qtype == mdns.TypeA) || seen[ip.String()] {
				continue
			}
			if h.allocations != nil && h.allocations.IsRouteIP(ip.String()) {
				continue
			}
			seen[ip.String()] = true
			ips = append(ips, ip)
		}
	}
	if len(ips) == 0 {
		if q.Qtype == mdns.TypeAAAA {
			h.writeAddressResponse(w, req, nil)
		} else {
			h.serverFailure(w, req)
		}
		return
	}
	resp := new(mdns.Msg)
	resp.SetReply(req)
	resp.RecursionAvailable = true
	slices.SortFunc(ips, func(a, b net.IP) int { return strings.Compare(a.String(), b.String()) })
	start := int((h.gamingNext.Add(1) - 1) % uint64(len(ips)))
	for i := range ips {
		ip := ips[(start+i)%len(ips)]
		hdr := mdns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: q.Qclass, Ttl: min(h.ttl, uint32(10))}
		if q.Qtype == mdns.TypeA {
			resp.Answer = append(resp.Answer, &mdns.A{Hdr: hdr, A: ip.To4()})
		} else {
			resp.Answer = append(resp.Answer, &mdns.AAAA{Hdr: hdr, AAAA: ip.To16()})
		}
	}
	h.writeForwardedResponse(w, req, resp, mode)
}

func (h *Handler) handleNormal(
	w mdns.ResponseWriter,
	req *mdns.Msg,
	mode string,
) {
	var resp *mdns.Msg
	var err error
	if h.resolver == nil {
		err = fmt.Errorf("DNS resolver unavailable")
	} else {
		resp, err = h.resolver.ResolveContext(probeContext(w), req)
	}
	if err != nil {
		log.Printf("dns: upstream resolution failed: %v", err)
		h.serverFailure(w, req)
		return
	}

	h.writeForwardedResponse(w, req, resp, mode)
}

// denyBlockedAlias rejects upstream aliases before their addresses are exposed.
func (h *Handler) denyBlockedAlias(w mdns.ResponseWriter, req, resp *mdns.Msg, mode string) bool {
	for _, rr := range resp.Answer {
		var target string
		var address net.IP
		switch a := rr.(type) {
		case *mdns.A:
			address = a.A
		case *mdns.AAAA:
			address = a.AAAA
		case *mdns.CNAME:
			target = a.Target
		case *mdns.HTTPS:
			if mode == "gaming" || protection.Current().Active(mode) {
				target = a.Target
			}
		case *mdns.SVCB:
			if mode == "gaming" || protection.Current().Active(mode) {
				target = a.Target
			}
		default:
			continue
		}
		if address != nil {
			ip, _ := netip.AddrFromSlice(address)
			if hit := protection.Current().SocialIP(mode, ip); hit.Deny {
				protection.Record(hit)
				setResolutionMode(w, string(domain.ModeBlock))
				refuse(w, req)
				return true
			}
			continue
		}
		if target == "" || target == "." {
			continue
		}
		result := protection.Current().Check(mode, target)
		if result.Deny || result.Target != "" || h.domains.IsBlockedForMode(target, mode) {
			if result.Deny || result.Target != "" {
				result.Deny = true
				protection.Record(result)
			}
			setResolutionMode(w, string(domain.ModeBlock))
			denied := new(mdns.Msg)
			denied.SetRcode(req, mdns.RcodeRefused)
			_ = w.WriteMsg(denied)
			return true
		}
	}
	return false
}

func (h *Handler) writeForwardedResponse(w mdns.ResponseWriter, req, resp *mdns.Msg, mode string) {
	if h.denyBlockedAlias(w, req, resp, mode) {
		return
	}

	if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
		limit := mdns.MinMsgSize
		if opt := req.IsEdns0(); opt != nil {
			limit = int(opt.UDPSize())
		}
		resp.Truncate(limit)
	}

	if err := w.WriteMsg(resp); err != nil {
		log.Printf("dns: write forwarded response: %v", err)
	}
}

func (h *Handler) handleHijack(
	w mdns.ResponseWriter,
	req *mdns.Msg,
	domainName string,
	mode string, choice edgeRequest,
) {
	qtype := req.Question[0].Qtype
	if len(req.Question) != 1 || req.Question[0].Qclass != mdns.ClassINET {
		h.serverFailure(w, req)
		return
	}
	switch qtype {
	case mdns.TypeHTTPS, mdns.TypeSVCB, mdns.TypeANY:
		h.writeAddressResponse(w, req, nil)
		return
	}
	// Legacy installations can synthesize A without a delegated resolver.
	if choice.aware() || mode == "gaming" || (h.resolver != nil && h.resolver.originAgentURL != "") || qtype != mdns.TypeA {
		if !choice.aware() && qtype == mdns.TypeAAAA && mode != "gaming" && (h.resolver == nil || (h.resolver.originAgentURL == "" && h.allocations == nil)) {
			h.writeAddressResponse(w, req, nil)
			return
		}
		if h.resolver == nil {
			h.serverFailure(w, req)
			return
		}
		var resp *mdns.Msg
		var err error
		if mode == "gaming" {
			resp, err = h.resolver.ResolveGaming(h.originContext(w, choice, domainName), req)
		} else {
			resp, err = h.resolver.ResolveContext(h.originContext(w, choice, domainName), req)
		}
		if err != nil || resp == nil || resp.Truncated || resp.Opcode != req.Opcode || !resp.Response || resp.Id != req.Id || len(resp.Question) != 1 || resp.Question[0] != req.Question[0] {
			if choice.aware() {
				choice.event(w, "origin_error", 0)
			}
			note(w, "reason", "origin unavailable or invalid reply")
			h.serverFailure(w, req)
			return
		}
		if h.denyBlockedAlias(w, req, resp, mode) {
			return
		}
		if !h.rewriteHijackAnswer(w, req, resp, domainName, choice) {
			return
		}
		if !h.currentAliasContext(w, choice) {
			h.serverFailure(w, req)
			return
		}
		h.writeForwardedResponse(w, req, resp, mode)
		return
	}

	ip, _ := h.managedAddress(w, domainName, qtype, choice)
	if ip == nil {
		h.serverFailure(w, req)
		return
	}
	h.writeAddressResponse(w, req, ip)
}

func (h *Handler) hijackIP(w mdns.ResponseWriter, domainName string, qtype uint16) net.IP {
	if h.allocations == nil {
		return nil
	}
	addressFor := func(lease allocation.Lease) net.IP {
		if qtype == mdns.TypeAAAA && lease.AddressIPv6 != "" {
			return net.ParseIP(lease.AddressIPv6)
		}
		return net.ParseIP(lease.Address)
	}
	selected, ok := h.allocations.NextCandidate(domainName, func(lease allocation.Lease) bool {
		ip := addressFor(lease)
		return lease.Type == allocation.TypeSNI && h.healthyAgent(lease.AgentID, lease.Type) &&
			ip != nil && (ip.To4() != nil) == (qtype == mdns.TypeA)
	})
	if !ok {
		note(w, "reason", "no active healthy SNI lease for requested family")
		return nil
	}
	note(w, "agent", selected.AgentID)
	note(w, "lease", selected.ID)
	return addressFor(*selected)
}

func (h *Handler) rewriteHijackAnswer(w mdns.ResponseWriter, req, resp *mdns.Msg, domainName string, choices ...edgeRequest) bool {
	// Rebuild from the question. Never copy arbitrary upstream RRsets,
	// address glue, service hints or proofs for data we have changed.
	q := req.Question[0]
	aware := len(choices) > 0 && choices[0].aware()
	ttl := h.ttl
	if aware {
		if q.Qtype == mdns.TypeA || q.Qtype == mdns.TypeAAAA {
			var ok bool
			ttl, ok = h.chainTTL(w, req, resp, choices[0], ttl)
			if !ok {
				return false
			}
		}
		resp.Authoritative = false
	}
	records := resp.Answer
	resp.Answer = nil
	resp.Extra = nil
	resp.AuthenticatedData = false
	resp.Ns = slices.DeleteFunc(resp.Ns, func(rr mdns.RR) bool { return rr.Header().Rrtype != mdns.TypeSOA })
	if resp.Rcode != mdns.RcodeSuccess {
		return true
	}
	if aware && q.Qtype == mdns.TypeCNAME {
		resp.Ns = nil
		return true
	}
	if q.Qtype != mdns.TypeA && q.Qtype != mdns.TypeAAAA {
		for _, rr := range records {
			hdr := rr.Header()
			if hdr.Class == q.Qclass && hdr.Rrtype == q.Qtype && mdns.CanonicalName(hdr.Name) == mdns.CanonicalName(q.Name) && q.Qtype != mdns.TypeRRSIG {
				resp.Answer = append(resp.Answer, rr)
			}
		}
		return true
	}
	aliases := make(map[string]*mdns.CNAME)
	addresses := make(map[string]*mdns.RR_Header)
	fail := func() bool { h.serverFailure(w, req); return false }
	for _, rr := range records {
		hdr := rr.Header()
		if hdr.Class != q.Qclass {
			return fail()
		}
		name := mdns.CanonicalName(hdr.Name)
		switch v := rr.(type) {
		case *mdns.CNAME:
			if prev := aliases[name]; prev != nil && mdns.CanonicalName(prev.Target) != mdns.CanonicalName(v.Target) {
				return fail()
			}
			aliases[name] = v
		case *mdns.A, *mdns.AAAA:
			if hdr.Rrtype == q.Qtype {
				addresses[name] = hdr
			}
		}
	}
	owner := mdns.CanonicalName(q.Name)
	var chain []mdns.RR
	for aliases[owner] != nil {
		if addresses[owner] != nil || len(chain) >= len(aliases) {
			return fail()
		}
		alias := aliases[owner]
		chain = append(chain, alias)
		owner = mdns.CanonicalName(alias.Target)
	}
	terminal := addresses[owner]
	if terminal == nil {
		// Keep authoritative NODATA. A bare alias can otherwise trigger an
		// unmanaged follow-up lookup. Preserve legacy dual-stack synthesis.
		if len(resp.Ns) > 0 || (len(chain) == 0 && q.Qtype == mdns.TypeA) {
			return true
		}
	}
	ip, available := h.managedAddress(w, domainName, q.Qtype, choices...)
	if !available {
		return fail()
	}
	if ip == nil {
		if q.Qtype == mdns.TypeA {
			return fail()
		}
		return true
	}
	if aware && len(chain) > 0 {
		owner = q.Name
		chain = nil
	}
	if terminal != nil {
		ttl = min(ttl, terminal.Ttl)
	}
	hdr := mdns.RR_Header{Name: owner, Rrtype: q.Qtype, Class: q.Qclass, Ttl: ttl}
	resp.Ns = nil
	if q.Qtype == mdns.TypeAAAA {
		resp.Answer = append(chain, &mdns.AAAA{Hdr: hdr, AAAA: ip.To16()})
	} else {
		resp.Answer = append(chain, &mdns.A{Hdr: hdr, A: ip.To4()})
	}
	return true
}

func (h *Handler) handleRoute(
	w mdns.ResponseWriter,
	req *mdns.Msg,
	domainName string,
) {
	qtype := req.Question[0].Qtype
	if len(req.Question) != 1 || req.Question[0].Qclass != mdns.ClassINET {
		h.serverFailure(w, req)
		return
	}
	if qtype == mdns.TypeHTTPS || qtype == mdns.TypeSVCB || qtype == mdns.TypeANY {
		h.writeAddressResponse(w, req, nil)
		return
	}
	if h.allocations == nil || (qtype != mdns.TypeA && qtype != mdns.TypeAAAA) {
		h.serverFailure(w, req)
		return
	}

	lease, ok := h.allocations.Get(domainName)
	if !ok {
		log.Printf("dns: no ROUTE allocation for %q", domainName)
		h.serverFailure(w, req)
		return
	}

	if lease.Type != allocation.TypeRoute || !h.healthyAgent(lease.AgentID, lease.Type) {
		h.serverFailure(w, req)
		return
	}
	ip := net.ParseIP(lease.Address)
	if ip == nil {
		log.Printf(
			"dns: invalid ROUTE address domain=%q address=%q",
			domainName,
			lease.Address,
		)
		h.serverFailure(w, req)
		return
	}

	if (ip.To4() != nil) != (qtype == mdns.TypeA) {
		h.writeAddressResponse(w, req, nil)
		return
	}
	h.writeAddressResponse(w, req, ip)
}

func (h *Handler) writeAddressResponse(
	w mdns.ResponseWriter,
	req *mdns.Msg,
	ip net.IP,
) {
	h.writeAddressResponseTTL(w, req, ip, h.ttl)
}

func (h *Handler) writeAddressResponseTTL(w mdns.ResponseWriter, req *mdns.Msg, ip net.IP, ttl uint32) {
	resp := new(mdns.Msg)
	resp.SetReply(req)
	q := req.Question[0]
	header := mdns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: mdns.ClassINET, Ttl: ttl}
	if ip != nil {
		if q.Qtype == mdns.TypeAAAA {
			resp.Answer = []mdns.RR{&mdns.AAAA{Hdr: header, AAAA: ip.To16()}}
		} else {
			resp.Answer = []mdns.RR{&mdns.A{Hdr: header, A: ip.To4()}}
		}
	}

	if err := w.WriteMsg(resp); err != nil {
		log.Printf("dns: write managed response: %v", err)
	}
}

func (h *Handler) serverFailure(
	w mdns.ResponseWriter,
	req *mdns.Msg,
) {
	resp := new(mdns.Msg)
	if req != nil {
		resp.SetRcode(req, mdns.RcodeServerFailure)
	} else {
		resp.SetRcode(&mdns.Msg{}, mdns.RcodeServerFailure)
	}

	if err := w.WriteMsg(resp); err != nil {
		log.Printf("dns: write SERVFAIL: %v", err)
	}
}

func responseWriterIP(w mdns.ResponseWriter) net.IP {
	if w == nil {
		return nil
	}
	peer := w.RemoteAddr()
	switch addr := peer.(type) {
	case nil:
		return nil
	case *net.UDPAddr:
		return addr.IP
	case *net.TCPAddr:
		return addr.IP
	}

	host, _, err := net.SplitHostPort(peer.String())
	if err != nil {
		return net.ParseIP(peer.String())
	}
	return net.ParseIP(host)
}

func ipString(ip net.IP) string {
	if ip == nil {
		return "unknown"
	}
	return ip.String()
}

func normalizeDomain(value string) string {
	value = strings.TrimSpace(value)
	value = strings.TrimSuffix(value, ".")
	return strings.ToLower(value)
}

func (h *Handler) handleSpecificIP(w mdns.ResponseWriter, req *mdns.Msg, address, mode string) {
	ip := net.ParseIP(address)
	if ip == nil {
		h.serverFailure(w, req)
		return
	}
	q := req.Question[0]
	switch q.Qtype {
	case mdns.TypeA:
		if v4 := ip.To4(); v4 != nil {
			h.writeAddressResponse(w, req, v4)
			return
		}
	case mdns.TypeAAAA:
		if ip.To4() == nil {
			h.writeAddressResponse(w, req, ip)
			return
		}
	default:
		setResolutionMode(w, "normal")
		h.handleNormal(w, req, mode)
		return
	}
	resp := new(mdns.Msg)
	resp.SetReply(req)
	_ = w.WriteMsg(resp)
}

// healthyAgent rejects stale or offline allocations at query time, even before the
// periodic offline sweeper runs. Never publish an allocation without a registry.
// SetAgentMaxAge aligns DNS query-time health checks with the configured
// offline timeout rather than relying on a hard-coded duration.
func (h *Handler) SetAgentMaxAge(age time.Duration) {
	if age > 0 {
		h.agentMaxAge = age
	}
}

func (h *Handler) healthyAgent(id string, leaseType allocation.Type) bool {
	if h.agents == nil || h.Guard.Excluded(id) {
		return false
	}
	agent, ok := h.agents.Get(id)
	if !ok || agent.Status != agentregistry.StatusOnline || agent.LastSeenAt.IsZero() || time.Since(agent.LastSeenAt) > h.agentMaxAge {
		return false
	}
	switch leaseType {
	case allocation.TypeSNI:
		return agent.Capacity.SNI > 0
	case allocation.TypeRoute:
		return agent.Capacity.Route > 0
	default:
		return false
	}
}

func isLoopbackDNSClient(w mdns.ResponseWriter) bool {
	if w == nil || w.RemoteAddr() == nil {
		return false
	}
	switch addr := w.RemoteAddr().(type) {
	case *net.UDPAddr:
		return addr.IP.IsLoopback()
	case *net.TCPAddr:
		return addr.IP.IsLoopback()
	}
	host, _, err := net.SplitHostPort(w.RemoteAddr().String())
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// setResolutionMode lets an optional telemetry response writer record the policy
// selected for this request without coupling DNS serving to the reporter.
func setResolutionMode(w mdns.ResponseWriter, mode string) {
	if reporter, ok := w.(interface{ SetResolutionMode(string) }); ok {
		reporter.SetResolutionMode(mode)
	}
}
