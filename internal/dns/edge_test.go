package dns

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/wraplink/dns-control/internal/agentregistry"
	"github.com/wraplink/dns-control/internal/allocation"
	"github.com/wraplink/dns-control/internal/domain"
	"github.com/wraplink/dns-control/internal/entitlement"
)

func edgeFixture(t testing.TB) (*Handler, edgeRequest) {
	t.Helper()
	now := time.Now()
	agents := agentregistry.NewStore()
	leases := allocation.NewStore()
	var inventory []agentregistry.Agent
	var active []allocation.Lease
	for i, id := range []string{"a", "b"} {
		v4 := fmt.Sprintf("11.1.1.%d", i+1)
		v6 := fmt.Sprintf("2600:abcd::%d", i+1)
		inventory = append(inventory, agentregistry.Agent{ID: id, Status: "online", LastSeenAt: now, Capacity: agentregistry.Capacity{SNI: 10}, Diagnostics: agentregistry.Diagnostics{AdvertisedIPs: []string{v4, v6}, SNIEnabled: true, GamingDynamicEnabled: true}})
		active = append(active, allocation.Lease{ID: id, AgentID: id, Domain: "test.invalid", State: allocation.StateActive, Type: allocation.TypeSNI, Address: v4, AddressIPv6: v6, ExpiresAt: now.Add(time.Minute)})
	}
	agents.ReplaceSnapshot(inventory)
	if err := leases.ReplaceSharedSnapshot(allocation.Snapshot{Revision: 1, GeneratedAt: now, Leases: active}, time.Minute); err != nil {
		t.Fatal(err)
	}
	h := NewHandler(nil, nil, leases, nil, 10, agents)
	h.SelectEdge = func(_ context.Context, b []byte) (string, error) {
		var in struct{ Entitlement string }
		if err := json.Unmarshal(b, &in); err != nil {
			return "", err
		}
		return in.Entitlement, nil
	}
	return h, edgeRequest{entitlement.Item{EntitlementID: "a", ClientIP: "192.0.2.1", ConnectionMode: "gaming"}, domain.EdgePolicySettings{Revision: 1, Enabled: true, Timeout: 30}, "test.invalid"}
}
func TestAffinityAcrossControllers(t *testing.T) {
	h, c := edgeFixture(t)
	other, _ := edgeFixture(t)
	if a, b := h.hijackIP(nil, c.name, mdns.TypeA), h.hijackIP(nil, c.name, mdns.TypeAAAA); a.String() != "11.1.1.1" || b.String() != "2600:abcd::2" {
		t.Fatal("expected legacy split", a, b)
	}
	var wg sync.WaitGroup
	for i := range 1000 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			handler := []*Handler{h, other}[i%2]
			q := c
			if i%4 >= 2 {
				q.grant.EntitlementID = "b"
			}
			d := c.name
			if i%8 >= 4 {
				d = ""
				q.name = "related.invalid"
			}
			for typ, want := range map[uint16][]string{mdns.TypeA: {"11.1.1.1", "11.1.1.2"}, mdns.TypeAAAA: {"2600:abcd::1", "2600:abcd::2"}} {
				ip, ok := handler.edgeAddress(nil, q, d, typ)
				if !ok || ip.String() != want[i/2%2] {
					t.Errorf("unexpected edge %v", ip)
				}
			}
		}()
	}
	wg.Wait()
}
func TestAffinityNoFamilyFallback(t *testing.T) {
	h, c := edgeFixture(t)
	var calls atomic.Int32
	h.SelectEdge = func(context.Context, []byte) (string, error) { calls.Add(1); return "a", nil }
	agents := h.agents.List()
	for i, a := range agents {
		if a.ID == "a" {
			agents[i].Diagnostics.AdvertisedIPs = []string{"11.1.1.1", "fe80::1"}
		}
	}
	h.agents.ReplaceSnapshot(agents)
	if ip, ok := h.edgeAddress(nil, c, c.name, mdns.TypeAAAA); !ok || ip != nil {
		t.Fatal(ip)
	}
	if ip, ok := h.edgeAddress(nil, c, c.name, mdns.TypeA); !ok || !ip.Equal(net.ParseIP("11.1.1.1")) || calls.Load() != 1 {
		t.Fatal(ip)
	}
	c.settings.Revision++
	h.edgeAddress(nil, c, c.name, mdns.TypeA)
	if calls.Load() != 2 {
		t.Fatal("stale revision")
	}
	for _, bad := range []string{"::", "::1", "ff02::1", "fe80::2", "fc00::1", "bad", "10.0.0.1", "100.64.0.1", "127.0.0.1", "::ffff:11.1.1.1"} {
		if publicEdge(bad) != nil {
			t.Error(bad)
		}
	}
}
func BenchmarkAffinityCache(b *testing.B) {
	h, c := edgeFixture(b)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, ok := h.edgeAddress(nil, c, c.name, mdns.TypeA); !ok {
				b.Error("missing edge")
				return
			}
		}
	})
}

func TestAffinityRecoveryAndBackendOutage(t *testing.T) {
	h, c := edgeFixture(t)
	agents := h.agents.List()
	if ip, ok := h.edgeAddress(nil, c, c.name, mdns.TypeA); !ok || ip.String() != "11.1.1.1" {
		t.Fatal(ip)
	}
	h.SelectEdge = func(context.Context, []byte) (string, error) { return "", context.DeadlineExceeded }
	if _, ok := h.edgeAddress(nil, c, c.name, mdns.TypeAAAA); !ok {
		t.Fatal("valid cached binding lost")
	}
	h.agents.ReplaceSnapshot(agents[1:])
	if _, ok := h.edgeAddress(nil, c, c.name, mdns.TypeAAAA); ok {
		t.Fatal("used offline cached agent")
	}
	h.SelectEdge = func(context.Context, []byte) (string, error) { return "b", nil }
	if ip, ok := h.edgeAddress(nil, c, c.name, mdns.TypeA); !ok || ip.String() != "11.1.1.2" {
		t.Fatal(ip)
	}
	h.agents.ReplaceSnapshot(agents)
	if ip, ok := h.edgeAddress(nil, c, c.name, mdns.TypeAAAA); !ok || ip.String() != "2600:abcd::2" {
		t.Fatal("stale failback", ip)
	}
	h.SelectEdge = func(context.Context, []byte) (string, error) { return "", context.DeadlineExceeded }
	c.settings.Revision++
	if _, ok := h.edgeAddress(nil, c, c.name, mdns.TypeA); ok {
		t.Fatal("accepted stale policy during outage")
	}
}
