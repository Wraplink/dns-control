package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wraplink/dns-control/internal/agentregistry"
	"github.com/wraplink/dns-control/internal/allocation"
	"github.com/wraplink/dns-control/internal/domain"
)

func TestGamingHeartbeatPolicyRefresh(t *testing.T) {
	rules, _ := domain.NewStore(nil)
	h := Handler{domains: rules, agents: agentregistry.NewStore(), allocations: allocation.NewStore()}
	h.agents.Upsert("test-edge", "test", agentregistry.Capacity{SNI: 1})
	for _, strategy := range []string{"hijack_all", "selective", ""} {
		if err := rules.Publish([]domain.Rule{{Domain: "fixed.example", Mode: domain.ModeSpecificIP, SpecificIP: "192.0.2.1"}}, nil, strategy); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("POST", "/", strings.NewReader(`{"agent_id":"test-edge"}`))
		req.Header.Set("X-WrapLink-Edge-Quota", "v1")
		w := httptest.NewRecorder()
		h.heartbeat(w, req)
		var r HeartbeatResponse
		if json.Unmarshal(w.Body.Bytes(), &r) != nil || !r.Registered || r.GamingPolicies["fixed.example"] != "specific_ip" || r.GamingHijackAll != (strategy == "hijack_all") {
			t.Fatal(w.Body.String())
		}
	}
}
