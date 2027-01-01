package dns

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/wraplink/dns-control/internal/allocation"
	"github.com/wraplink/dns-control/internal/domain"
	"github.com/wraplink/dns-control/internal/entitlement"
)

type edgeRequest struct {
	grant    entitlement.Item
	settings domain.EdgePolicySettings
	name     string
}
type edgeSelector func(context.Context, []byte) (string, error)
type binding struct {
	agent string
	until time.Time
}
type bindingKey struct {
	entitlement, ip, mode, scope string
	revision                     uint64
}
type bindingCache struct {
	sync.Mutex
	items map[bindingKey]binding
}

func (h *Handler) managedAddress(w mdns.ResponseWriter, d string, t uint16, choices ...edgeRequest) (net.IP, bool) {
	if len(choices) > 0 && choices[0].settings.Enabled {
		return h.edgeAddress(w, choices[0], d, t)
	}
	return h.hijackIP(w, d, t), true
}

func publicEdge(raw string) net.IP {
	a, err := netip.ParseAddr(raw)
	if err != nil || a.Zone() != "" || a.Is4In6() || !a.IsGlobalUnicast() || a.IsPrivate() {
		return nil
	}
	for _, prefix := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32", "2002::/16"} {
		if netip.MustParsePrefix(prefix).Contains(a) {
			return nil
		}
	}
	if a.Is6() && !netip.MustParsePrefix("2000::/3").Contains(a) {
		return nil
	}
	return net.IP(a.AsSlice())
}

// Cache only a logical ID. Rebuild the eligible addresses from current
// leases and diagnostics for every query, including cache hits.
func (h *Handler) edgeAddress(w mdns.ResponseWriter, c edgeRequest, d string, t uint16) (net.IP, bool) {
	return h.lookupEdge(w, c, d, t, false)
}

type preferredOrigin struct{}

// Only reuse a previous eligible binding. Origin lookups for nonexistent
// names and blocked aliases must not create affinity rows.
func (h *Handler) originContext(w mdns.ResponseWriter, c edgeRequest, d string) context.Context {
	ctx := probeContext(w)
	if c.settings.Enabled {
		if ip, ok := h.lookupEdge(w, c, d, mdns.TypeA, true); ok {
			return context.WithValue(ctx, preferredOrigin{}, ip)
		}
	}
	return ctx
}

func (h *Handler) lookupEdge(w mdns.ResponseWriter, c edgeRequest, d string, t uint16, cachedOnly bool) (net.IP, bool) {
	if h.SelectEdge == nil || h.agents == nil || c.grant.EntitlementID == "" || c.settings.Timeout <= 0 {
		return nil, false
	}
	ips := map[string][]net.IP{}
	add := func(id string, addresses []string) {
		a, ok := h.agents.Get(id)
		if !ok || !h.healthyAgent(id, allocation.TypeSNI) || time.Since(a.LastSeenAt) > time.Duration(c.settings.Timeout)*time.Second || !a.Diagnostics.SNIEnabled {
			return
		}
		for _, raw := range addresses {
			ip := publicEdge(raw)
			if ip == nil || (h.allocations != nil && h.allocations.IsRouteIP(ip.String())) {
				continue
			}
			if slices.ContainsFunc(a.Diagnostics.AdvertisedIPs, func(v string) bool { return ip.Equal(net.ParseIP(v)) }) {
				ips[id] = append(ips[id], ip)
			}
		}
	}
	if d == "" {
		for _, a := range h.agents.List() {
			if a.Diagnostics.GamingDynamicEnabled {
				add(a.ID, a.Diagnostics.AdvertisedIPs)
			}
		}
	} else if h.allocations != nil {
		for _, l := range h.allocations.ActiveCandidates(d) {
			if l.Type == allocation.TypeSNI {
				add(l.AgentID, []string{l.Address, l.AddressIPv6})
			}
		}
	}
	ids := []string{}
	for id, addresses := range ips {
		if slices.ContainsFunc(addresses, func(ip net.IP) bool { return ip.To4() != nil }) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil, false
	}
	// A binding has no family-specific data. Keep one current ID per
	// authorized scope so recovery cannot resurrect an older candidate set.
	key := bindingKey{entitlement: c.grant.EntitlementID, ip: c.grant.ClientIP, mode: c.grant.ConnectionMode, revision: c.settings.Revision}
	if c.settings.Strategy == "domain" {
		key.scope = c.name
	}
	cache := &h.bindings
	cache.Lock()
	b := cache.items[key]
	cache.Unlock()
	if !time.Now().Before(b.until) || !slices.Contains(ids, b.agent) {
		if cachedOnly {
			return nil, false
		}
		if c.aware() {
			c.event(w, "binding_miss", 0)
		}
		slices.Sort(ids)
		_, probe := w.(*probeWriter)
		payload, _ := json.Marshal(struct {
			Entitlement, IP, Mode, Domain, Name string
			Candidates                          []string
			Revision                            uint64
			Probe                               bool
		}{c.grant.EntitlementID, c.grant.ClientIP, c.grant.ConnectionMode, d, c.name, ids, c.settings.Revision, probe})
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		id, err := h.SelectEdge(ctx, payload)
		if err != nil || !slices.Contains(ids, id) {
			return nil, false
		}
		// Do not use a grant or a lease that expired while waiting for selection.
		if h.entitlements != nil {
			current, ok := h.entitlements.Get(responseWriterIP(w))
			if !ok || current.EntitlementID != c.grant.EntitlementID || current.ConnectionMode != c.grant.ConnectionMode {
				return nil, false
			}
		}
		if c.aware() {
			if b.agent != "" && b.agent != id {
				c.event(w, "replacement", 0)
			} else {
				c.event(w, "backend_selection", 0)
			}
		}
		b = binding{id, time.Now().Add(2 * time.Second)}
		cache.Lock()
		if cache.items == nil || len(cache.items) >= 8192 {
			if c.aware() {
				if len(cache.items) >= 8192 {
					cnameEvents.Add("cache_reset", 1)
				}
				// Avoid growing the map under the shared lock during a cold session burst.
				cache.items = make(map[bindingKey]binding, 1024)
			} else {
				cache.items = make(map[bindingKey]binding)
			}
		}
		cache.items[key] = b
		cache.Unlock()
		// Re-evaluate the selected ID against the latest allocation and health snapshot.
		return h.lookupEdge(w, c, d, t, true)
	}
	if c.aware() && !cachedOnly {
		c.event(w, "binding_hit", 0)
	}
	note(w, "agent", b.agent)
	for _, ip := range ips[b.agent] {
		if (ip.To4() != nil) == (t == mdns.TypeA) {
			return ip, true
		}
	}
	return nil, t == mdns.TypeAAAA
}
