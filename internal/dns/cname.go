package dns

import (
	"expvar"
	"log/slog"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/wraplink/dns-control/internal/domain"
)

// Only fixed event names and bounded depths. No public debug listener.
var cnameEvents = expvar.NewMap("dns_cname")

func (c edgeRequest) aware() bool {
	s := c.settings
	return s.CNAME && s.Enabled && s.Strategy == "session" && (c.grant.ConnectionMode == "gaming" || c.grant.ConnectionMode == "developer")
}

func (c edgeRequest) event(w mdns.ResponseWriter, event string, depth int) {
	cnameEvents.Add(event, 1)
	if _, probe := w.(*probeWriter); probe {
		note(w, "cname_"+event, depth)
	}
	if c.settings.Diagnostics {
		slog.Info("dns_cname", "event", event, "depth", depth)
	}
}

// Inspect only the connected path in one trusted recursive reply. Never
// initiate a lookup for an upstream-supplied name or remember it as a grant.
func (h *Handler) chainTTL(w mdns.ResponseWriter, req, resp *mdns.Msg, c edgeRequest, ttl uint32) (uint32, bool) {
	if !c.aware() {
		return ttl, true
	}
	s := c.settings
	q := req.Question[0]
	depth := 0
	fail := func(reason string) (uint32, bool) {
		c.event(w, reason, depth)
		h.serverFailure(w, req)
		return 0, false
	}
	if s.Depth < 1 || s.Depth > 16 || s.Lifetime < 1 || s.Lifetime > 300 || resp == nil || !resp.Response || resp.Truncated || resp.Id != req.Id || resp.Opcode != req.Opcode || len(resp.Question) != 1 || resp.Question[0] != q {
		return fail("invalid")
	}
	if resp.Rcode != mdns.RcodeSuccess {
		c.event(w, "upstream_rcode", 0)
		return ttl, true
	}
	owner := mdns.CanonicalName(q.Name)
	seen := map[string]bool{}
	for {
		if seen[owner] {
			return fail("loop")
		}
		seen[owner] = true
		next := ""
		address := false
		for _, rr := range resp.Answer {
			hdr := rr.Header()
			if mdns.CanonicalName(hdr.Name) != owner {
				continue
			}
			if hdr.Class != q.Qclass {
				return fail("invalid")
			}
			switch v := rr.(type) {
			case *mdns.CNAME:
				target := mdns.CanonicalName(v.Target)
				if _, ok := mdns.IsDomainName(target); !ok || target == "." || (next != "" && next != target) {
					return fail("invalid")
				}
				next = target
				ttl = min(ttl, hdr.Ttl, uint32(s.Lifetime))
			case *mdns.A, *mdns.AAAA:
				address = true
				if depth > 0 && hdr.Rrtype == q.Qtype {
					ttl = min(ttl, hdr.Ttl)
				}
			}
		}
		if next == "" {
			break
		}
		if address {
			return fail("mixed_owner")
		}
		if depth >= s.Depth {
			return fail("depth_limit")
		}
		depth++
		// Explicit target rules govern direct requests. Only blocks propagate
		// (denyBlockedAlias runs before this walk). Never borrow a target lease.
		r, matched, dynamic, current := h.domains.LookupEdge(next, c.grant.ConnectionMode)
		if current != s {
			return fail("policy_changed")
		}
		if matched && r.Mode == domain.ModeBlock {
			refuse(w, req)
			return 0, false
		}
		if dynamic || (matched && r.Mode == domain.ModeHijack) {
			c.event(w, "eligible", depth)
		} else if matched {
			c.event(w, "explicit_exception", depth)
		} else {
			c.event(w, "unmanaged_target", depth)
		}
		owner = next
	}
	if depth > 0 {
		c.event(w, "alias_only", depth)
		cnameEvents.Add("hops", int64(depth))
	}
	return ttl, true
}

func (c edgeRequest) finish(start time.Time) {
	cnameEvents.Add("queries", 1)
	cnameEvents.Add("duration_us", time.Since(start).Microseconds())
}

// Origin resolution can outlive a grant or a policy snapshot. Check again
// before emitting the response, including when no backend selection was needed.
func (h *Handler) currentAliasContext(w mdns.ResponseWriter, c edgeRequest) bool {
	if !c.aware() {
		return true
	}
	if (h.policiesAvailable != nil && !h.policiesAvailable()) || !h.domains.EdgeSnapshotCurrent(c.settings) {
		c.event(w, "policy_changed", 0)
		return false
	}
	if h.entitlements != nil {
		grant, ok := h.entitlements.Get(responseWriterIP(w))
		if !ok || grant.EntitlementID != c.grant.EntitlementID || grant.ConnectionMode != c.grant.ConnectionMode {
			c.event(w, "grant_changed", 0)
			return false
		}
	}
	return true
}
