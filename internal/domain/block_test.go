package domain

import "testing"

func TestBlockRule(t *testing.T) {
	rule := Rule{Domain: "blocked.example", Mode: ModeBlock}.Normalize()
	if err := rule.Validate(); err != nil {
		t.Fatalf("block rule rejected: %v", err)
	}
	if rule.Mode != ModeBlock {
		t.Fatalf("unexpected mode: %q", rule.Mode)
	}
	if err := (Rule{Domain: "blocked.example", Mode: ModeBlock, SpecificIP: "192.0.2.1"}).Validate(); err == nil {
		t.Fatal("block rule must reject specific IP")
	}
}

func TestAncestorBlockOverridesSpecificPolicies(t *testing.T) {
	rules := []Rule{
		{Domain: "blocked.example", Mode: ModeBlock},
		{Domain: "normal.blocked.example", Mode: ModeNormal},
		{Domain: "hijack.blocked.example", Mode: ModeHijack},
		{Domain: "route.blocked.example", Mode: ModeRoute, Route: &RoutePolicy{Protocol: "tcp_udp"}},
		{Domain: "ip.blocked.example", Mode: ModeSpecificIP, SpecificIP: "192.0.2.1"},
	}
	store, err := NewStore(rules)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"blocked.example", "NORMAL.BLOCKED.EXAMPLE.", "hijack.blocked.example",
		"route.blocked.example", "ip.blocked.example", "deep.normal.blocked.example",
	} {
		if !store.IsBlocked(name) {
			t.Errorf("ancestor block did not apply to %s", name)
		}
	}
	for _, name := range []string{"notblocked.example", "blocked.example.net", "allowed.example"} {
		if store.IsBlocked(name) {
			t.Errorf("unexpected block for %s", name)
		}
	}
	if err := store.Replace(rules[1:]); err != nil {
		t.Fatal(err)
	}
	if store.IsBlocked("normal.blocked.example") {
		t.Fatal("removed ancestor block remained active")
	}
}

func TestBlockScopesIncludeGlobalAndApplicableAncestors(t *testing.T) {
	store, err := NewStore([]Rule{
		{Domain: "example.com", Mode: ModeBlock, ConnectionModes: []string{"developer", "proxy"}},
		{Domain: "child.example.com", Mode: ModeNormal},
		{Domain: "global.example", Mode: ModeBlock},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"gaming", "developer", "proxy"} {
		if got, want := store.IsBlockedForMode("child.example.com", mode), mode != "gaming"; got != want {
			t.Errorf("scoped ancestor block in %s = %v, want %v", mode, got, want)
		}
		if !store.IsBlockedForMode("global.example", mode) {
			t.Errorf("global block missing in %s", mode)
		}
	}
}
