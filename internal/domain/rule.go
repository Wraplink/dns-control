package domain

import (
	"fmt"
	"net"
	"strings"
)

// ConnectionModes scopes managed rules per client. Empty means all modes.
// Legacy connection modes are normalized during policy migration.
type Rule struct {
	Domain          string           `yaml:"domain" json:"domain"`
	Mode            Mode             `yaml:"mode" json:"mode"`
	SpecificIP      string           `yaml:"specific_ip,omitempty" json:"specific_ip,omitempty"`
	ConnectionModes []string         `yaml:"connection_modes,omitempty" json:"connection_modes,omitempty"`
	Assignment      *RouteAssignment `yaml:"assignment,omitempty" json:"assignment,omitempty"`
	Route           *RoutePolicy     `yaml:"route,omitempty" json:"route,omitempty"`
}

type RouteAssignment struct {
	AgentID    string `yaml:"agent_id" json:"agent_id"`
	PublicIP   string `yaml:"public_ip" json:"public_ip"`
	State      string `yaml:"state" json:"state"`
	Generation int64  `yaml:"generation" json:"generation"`
}

type RoutePolicy struct {
	DestinationIP        string `yaml:"destination_ip" json:"destination_ip"`
	Protocol             string `yaml:"protocol" json:"protocol"`
	DestinationPortStart uint16 `yaml:"destination_port_start,omitempty" json:"destination_port_start,omitempty"`
	DestinationPortEnd   uint16 `yaml:"destination_port_end,omitempty" json:"destination_port_end,omitempty"`
}

func (r Rule) Normalize() Rule {
	r.Domain = normalizeDomain(r.Domain)
	r.SpecificIP = strings.TrimSpace(r.SpecificIP)
	for i, mode := range r.ConnectionModes {
		r.ConnectionModes[i] = canonicalConnectionMode(strings.ToLower(strings.TrimSpace(mode)))
	}

	if r.Route != nil {
		route := *r.Route
		route.DestinationIP = strings.TrimSpace(route.DestinationIP)
		route.Protocol = strings.ToLower(strings.TrimSpace(route.Protocol))
		r.Route = &route
	}

	return r
}

func (r Rule) Validate() error {
	if r.Domain == "" {
		return fmt.Errorf("domain cannot be empty")
	}

	if strings.Contains(r.Domain, "*") {
		if r.Mode == ModeRoute || r.Mode == ModeHijack {
			return fmt.Errorf("wildcard domain %q requires a non-allocation policy (normal, block, specific_ip)", r.Domain)
		}
		literal := false
		for _, label := range strings.Split(r.Domain, ".") {
			if label == "*" {
				continue
			}
			if label == "" || strings.Contains(label, "*") {
				return fmt.Errorf("invalid wildcard domain %q", r.Domain)
			}
			literal = true
		}
		if !literal || len(r.Domain) > 253 {
			return fmt.Errorf("invalid wildcard domain %q", r.Domain)
		}
	}

	if !r.Mode.Valid() {
		return fmt.Errorf(
			"invalid mode %q for domain %q",
			r.Mode,
			r.Domain,
		)
	}

	for _, mode := range r.ConnectionModes {
		if canonicalConnectionMode(mode) != "gaming" && canonicalConnectionMode(mode) != "developer" && canonicalConnectionMode(mode) != "proxy" {
			return fmt.Errorf("invalid connection_mode %q for domain %q (use gaming, developer or proxy)", mode, r.Domain)
		}
	}

	if r.Mode == ModeSpecificIP {
		if net.ParseIP(r.SpecificIP) == nil {
			return fmt.Errorf("specific_ip must be a valid IP address for domain %q", r.Domain)
		}
		if r.Route != nil {
			return fmt.Errorf("route policy is not valid for specific_ip domain %q", r.Domain)
		}
		return nil
	}
	if r.SpecificIP != "" {
		return fmt.Errorf("specific_ip is only valid for specific_ip mode domain %q", r.Domain)
	}
	if r.Mode != ModeRoute {
		if r.Route != nil {
			return fmt.Errorf(
				"route policy is only valid for route mode domain %q",
				r.Domain,
			)
		}
		return nil
	}

	if r.Route == nil {
		return fmt.Errorf(
			"route policy is required for route mode domain %q",
			r.Domain,
		)
	}

	// An unassigned route may still be awaiting backend DNS resolution. Keep
	// it in the snapshot, but allocation reconciliation must fail closed.
	if r.Route.DestinationIP == "" && r.Assignment == nil {
		// No destination is needed until an authoritative assignment exists.
	} else if ip := net.ParseIP(r.Route.DestinationIP); ip == nil {
		return fmt.Errorf(
			"route destination_ip must be a valid IP address for domain %q",
			r.Domain,
		)
	}

	switch r.Route.Protocol {
	case "tcp", "udp", "tcp_udp":
	default:
		return fmt.Errorf(
			"route protocol must be tcp, udp, or tcp_udp for domain %q",
			r.Domain,
		)
	}

	start := r.Route.DestinationPortStart
	end := r.Route.DestinationPortEnd
	if start == 0 && end == 0 {
		return nil
	}
	if start == 0 || end == 0 {
		return fmt.Errorf(
			"route destination port range must specify both start and end for domain %q",
			r.Domain,
		)
	}
	if start > end {
		return fmt.Errorf(
			"route destination port start cannot exceed end for domain %q",
			r.Domain,
		)
	}

	return nil
}

// AppliesTo reports whether a managed rule should affect the requesting user.
func (r Rule) AppliesTo(connectionMode string) bool {
	connectionMode = canonicalConnectionMode(connectionMode)
	if connectionMode != "gaming" && connectionMode != "developer" && connectionMode != "proxy" {
		return false
	}
	if len(r.ConnectionModes) == 0 {
		return true
	}
	for _, mode := range r.ConnectionModes {
		if canonicalConnectionMode(mode) == connectionMode {
			return true
		}
	}
	return false
}

func canonicalConnectionMode(mode string) string {
	switch mode {
	case "", "smart":
		return "gaming"
	case "streaming":
		return "developer"
	default:
		return mode
	}
}

func normalizeDomain(value string) string {
	value = strings.TrimSpace(value)
	value = strings.TrimSuffix(value, ".")
	value = strings.ToLower(value)

	return value
}
