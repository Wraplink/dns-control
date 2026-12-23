package api

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wraplink/dns-control/internal/agentregistry"
	"github.com/wraplink/dns-control/internal/allocation"
	"github.com/wraplink/dns-control/internal/dns"
	"github.com/wraplink/dns-control/internal/domain"
	"github.com/wraplink/dns-control/internal/entitlement"
)

func TestServingProbe(t *testing.T) {
	rules, err := domain.NewStore([]domain.Rule{{Domain: "example.org", Mode: domain.ModeHijack, ConnectionModes: []string{"developer"}}})
	if err != nil {
		t.Fatal(err)
	}
	agents := agentregistry.NewStore()
	agents.Upsert("edge", "test", agentregistry.Capacity{SNI: 1})
	access := entitlement.NewStore(time.Minute)
	now := time.Now()
	access.Replace(entitlement.Snapshot{Entitlements: []entitlement.Item{{ClientIP: "192.0.2.7", ConnectionMode: "developer", RemainingBytes: 10, DataLimitBytes: 20, ExpiresAt: now.Add(time.Hour)}}})
	serving := allocation.NewStore()
	if err := serving.ReplaceSharedSnapshot(allocation.Snapshot{GeneratedAt: now, Revision: 42, Leases: []allocation.Lease{{ID: "active", AgentID: "edge", Address: "198.51.100.5", State: allocation.StateActive, Domain: "example.org", Type: allocation.TypeSNI, ExpiresAt: now.Add(time.Minute)}}}, time.Minute); err != nil {
		t.Fatal(err)
	}
	status := &DomainSyncStatus{Enabled: true}
	status.Record(25, 1, nil)
	legacy := allocation.NewStore()
	probe := dns.NewHandler(nil, rules, serving, access, 30, agents)
	probe.ObserveActivity = func(string, time.Time) { t.Fatal("probe renewed access") }
	api := NewHandlerWithRouteReporter(t.Context(), rules, legacy, agentregistry.NewStore(), access, "secret", "", status, nil, serving, agents, probe)
	for _, tc := range []struct {
		path, method, auth string
		code               int
		want               []string
	}{
		{"/api/v1/dns/probe", "POST", "", 401, nil},
		{"/api/v1/dns/probe", "POST", "Bearer secret", 200, []string{"developer", "active", "edge", "198.51.100.5", "NOERROR", "hijack", "selective", `"policy_revision":25`, `"allocation_revision":42`}},
		{"/api/v1/leases", "GET", "Bearer secret", 200, []string{"active", "198.51.100.5"}},
		{"/api/v1/agents", "GET", "Bearer secret", 200, []string{"edge"}},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{"ip":"::ffff:192.0.2.7","name":"example.org","type":"A"}`))
		req.Header.Set("Authorization", tc.auth)
		out := httptest.NewRecorder()
		api.ServeHTTP(out, req)
		if out.Code != tc.code || strings.Contains(out.Body.String(), "secret") {
			t.Fatal(out.Code, out.Body.String())
		}
		for _, want := range tc.want {
			if !strings.Contains(out.Body.String(), want) {
				t.Errorf("missing %q in %s", want, out.Body)
			}
		}
	}
	if len(legacy.List()) != 0 {
		t.Fatal("changed legacy allocations")
	}
}
