package dns

import (
	mdns "github.com/miekg/dns"
	"github.com/wraplink/dns-control/internal/agentregistry"
	"github.com/wraplink/dns-control/internal/allocation"
	"github.com/wraplink/dns-control/internal/domain"
	"testing"
)

func TestFullRouteReservationRevokesOverlappingSNILease(t *testing.T) {
	const parent = "game.example"
	const route = "route.game.example"
	const other = "other.game.example"
	const ip = "192.0.2.140"
	const agent = "test-edge"
	policy := domain.Rule{Domain: parent, Mode: domain.ModeHijack}
	policies, err := domain.NewStore([]domain.Rule{policy})
	if err != nil {
		t.Fatal(err)
	}
	leases := allocation.NewStore()
	leases.ReconcilePolicies([]domain.Rule{policy})
	sni := leases.Poll(agent, 1, 0)
	if len(sni) != 1 || !leases.Activate(sni[0].ID, agent, ip, parent, "") {
		t.Fatal("cannot activate initial SNI lease")
	}
	snapshot := []domain.Rule{policy, {
		Domain: route, Mode: domain.ModeRoute, Route: &domain.RoutePolicy{DestinationIP: "198.51.100.10", Protocol: "tcp"},
		Assignment: &domain.RouteAssignment{AgentID: agent, PublicIP: ip, Generation: 1},
	}}
	if err := policies.Replace(snapshot); err != nil {
		t.Fatal(err)
	}
	leases.ReconcilePolicies(snapshot)
	full := leases.Poll(agent, 0, 1)
	if len(full) != 1 || !leases.ActivateWithGeneration(full[0].ID, agent, ip, "", "route-id", 1) {
		t.Fatal("cannot activate full route")
	}
	if release := leases.Heartbeat(agent, []string{sni[0].ID}); len(release) != 1 || release[0] != sni[0].ID {
		t.Fatalf("overlapping lease was not revoked: %v", release)
	}
	replacement := leases.Poll(agent, 1, 0)
	if len(replacement) != 1 || replacement[0].ID == sni[0].ID {
		t.Fatalf("expected a fresh SNI lease, got %v", replacement)
	}
	if leases.Activate(replacement[0].ID, agent, "::ffff:"+ip, parent, "") {
		t.Fatal("SNI activation accepted reserved IP")
	}
	if leases.AddActiveReplica(parent, "another-agent", ip) {
		t.Fatal("SNI replica accepted reserved IP")
	}
	agents := agentregistry.NewStore()
	agents.Upsert(agent, "test", agentregistry.Capacity{SNI: 1, Route: 1})
	handler := NewHandler(nil, policies, leases, nil, 30, agents)
	for _, tc := range []struct {
		hostname, want string
		rcode          int
	}{
		{route, ip, mdns.RcodeSuccess},
		{other, "", mdns.RcodeServerFailure},
		{other, "192.0.2.141", mdns.RcodeSuccess},
	} {
		if tc.hostname == other && tc.want != "" && !leases.Activate(replacement[0].ID, agent, tc.want, parent, "") {
			t.Fatal("could not activate replacement SNI lease")
		}
		w := &memoryDNSWriter{}
		q := new(mdns.Msg)
		q.SetQuestion(mdns.Fqdn(tc.hostname), mdns.TypeA)
		handler.ServeDNS(w, q)
		if w.response == nil || w.response.Rcode != tc.rcode {
			t.Fatalf("%s: response %v, want rcode %d", tc.hostname, w.response, tc.rcode)
		}
		if tc.want == "" {
			if len(w.response.Answer) != 0 {
				t.Fatalf("%s: unexpected answers %v", tc.hostname, w.response.Answer)
			}
			continue
		}
		if len(w.response.Answer) != 1 {
			t.Fatalf("%s: response %v", tc.hostname, w.response)
		}
		a, ok := w.response.Answer[0].(*mdns.A)
		if !ok || a.A.String() != tc.want {
			t.Fatalf("%s: answer %v, want %s", tc.hostname, w.response.Answer, tc.want)
		}
	}
}
