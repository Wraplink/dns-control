package api

import (
	"github.com/wraplink/dns-control/internal/agentregistry"
	"github.com/wraplink/dns-control/internal/allocation"
	"github.com/wraplink/dns-control/internal/entitlement"
)

type RegisterRequest struct {
	AgentID     string                    `json:"agent_id"`
	Region      string                    `json:"region,omitempty"`
	Capacity    agentregistry.Capacity    `json:"capacity"`
	Diagnostics agentregistry.Diagnostics `json:"diagnostics"`
}

type RegisterResponse struct {
	OK    bool                `json:"ok"`
	Agent agentregistry.Agent `json:"agent"`
}

type PollRequest struct {
	AgentID   string                 `json:"agent_id"`
	Available agentregistry.Capacity `json:"available"`
}

type PollResponse struct {
	Revision uint64             `json:"revision"`
	Leases   []allocation.Lease `json:"leases"`
}

type HeartbeatRequest struct {
	AgentID             string   `json:"agent_id"`
	LeaseIDs            []string `json:"lease_ids"`
	EntitlementRevision uint64   `json:"entitlement_revision"`
}

type HeartbeatResponse struct {
	GamingPolicies      map[string]string   `json:"gaming_policies"`
	GamingHijackAll     bool                `json:"gaming_hijack_all"`
	BlockedDomains      []string            `json:"blocked_domains"`
	OK                  bool                `json:"ok"`
	Registered          bool                `json:"registered"`
	Revision            uint64              `json:"revision"`
	ReleaseLeaseIDs     []string            `json:"release_lease_ids,omitempty"`
	EntitlementEnforced bool                `json:"entitlement_enforced"`
	EntitlementRevision uint64              `json:"entitlement_revision"`
	Entitlements        []entitlement.Grant `json:"entitlements,omitempty"`
}

type ReportRequest struct {
	AgentID string `json:"agent_id"`
	LeaseID string `json:"lease_id"`

	Success bool `json:"success"`

	AddressIPv6 string `json:"address_ipv6,omitempty"`
	Address     string `json:"address,omitempty"`
	SNI         string `json:"sni,omitempty"`
	RouteID     string `json:"route_id,omitempty"`
	Generation  int64  `json:"generation,omitempty"`
}

type ReportResponse struct {
	OK bool `json:"ok"`
}

type LeasesResponse struct {
	Revision uint64             `json:"revision"`
	Leases   []allocation.Lease `json:"leases"`
}

type AgentsResponse struct {
	Agents []agentregistry.Agent `json:"agents"`
}
