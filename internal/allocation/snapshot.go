package allocation

import (
	"fmt"
	"net/netip"
	"time"
)

type Snapshot struct {
	Revision    uint64    `json:"revision"`
	GeneratedAt time.Time `json:"generated_at"`
	Leases      []Lease   `json:"leases"`
}

// ReplaceSharedSnapshot replaces the complete allocation view, never merges it.
// Call only on a dedicated read-only Store, not the legacy allocator.
func (s *Store) ReplaceSharedSnapshot(snapshot Snapshot, maxAge time.Duration) error {
	now := time.Now().UTC()
	if maxAge <= 0 || snapshot.GeneratedAt.IsZero() || snapshot.GeneratedAt.After(now.Add(5*time.Second)) || now.Sub(snapshot.GeneratedAt) > maxAge || snapshot.Leases == nil {
		return fmt.Errorf("invalid or stale allocation snapshot")
	}
	next := make(map[string]*Lease, len(snapshot.Leases))
	ids := make(map[string]bool)
	owners := make(map[string]bool)
	for _, lease := range snapshot.Leases {
		name := normalize(lease.Domain)
		ip, err := netip.ParseAddr(lease.Address)
		if name == "" || name != lease.Domain || lease.ID == "" || ids[lease.ID] || lease.AgentID == "" || lease.State != StateActive || lease.Revision > snapshot.Revision || lease.ExpiresAt.IsZero() || err != nil || ip.Zone() != "" {
			return fmt.Errorf("invalid allocation in snapshot")
		}
		if lease.Type != TypeSNI && lease.Type != TypeRoute {
			return fmt.Errorf("invalid allocation type")
		}
		if lease.AddressIPv6 != "" {
			v6, err := netip.ParseAddr(lease.AddressIPv6)
			if err != nil || !v6.Is6() || v6.Is4In6() || v6.Zone() != "" || lease.Type != TypeSNI {
				return fmt.Errorf("invalid secondary address")
			}
		}
		if lease.Type == TypeRoute && lease.Generation <= 0 {
			return fmt.Errorf("missing route generation")
		}
		owner := name + "#" + lease.AgentID
		if owners[owner] {
			return fmt.Errorf("duplicate allocation owner")
		}
		owners[owner] = true
		ids[lease.ID] = true
		if !lease.ExpiresAt.After(now) {
			continue
		}
		// Cap local validity at the snapshot freshness deadline.
		deadline := snapshot.GeneratedAt.Add(maxAge)
		if lease.ExpiresAt.After(deadline) {
			lease.ExpiresAt = deadline
		}
		key := name
		if _, exists := next[key]; exists {
			if lease.Type != TypeSNI || next[key].Type != TypeSNI {
				return fmt.Errorf("conflicting route allocation")
			}
			key = name + "#replica#" + lease.AgentID
		}
		copy := lease
		next[key] = &copy
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if snapshot.Revision < s.revision || snapshot.GeneratedAt.Before(s.snapshotGeneratedAt) {
		return fmt.Errorf("older allocation snapshot")
	}
	s.leases = next
	s.revision = snapshot.Revision
	s.snapshotGeneratedAt = snapshot.GeneratedAt
	for name := range s.roundRobin {
		if _, ok := next[name]; !ok {
			delete(s.roundRobin, name)
		}
	}
	return nil
}
