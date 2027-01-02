package api

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/wraplink/dns-control/internal/agentregistry"
	"github.com/wraplink/dns-control/internal/allocation"
	"github.com/wraplink/dns-control/internal/backendregistry"
	"github.com/wraplink/dns-control/internal/dns"
	"github.com/wraplink/dns-control/internal/domain"
	"github.com/wraplink/dns-control/internal/entitlement"
)

type Handler struct {
	servingLeases     *allocation.Store
	servingAgents     *agentregistry.Store
	probe             *dns.Handler
	sharedAllocations bool
	domains           *domain.Store
	allocations       *allocation.Store
	agents            *agentregistry.Store
	entitlements      *entitlement.Store
	token             string
	originIPv4Token   string
	resolver          *dns.Resolver
	syncStatus        *DomainSyncStatus
	backendRoutes     *backendregistry.Client
	router            http.Handler
	reportMu          sync.Mutex
	reported          map[string]backendregistry.RouteActivation
}

func NewHandler(
	domains *domain.Store,
	allocations *allocation.Store,
	agents *agentregistry.Store,
	entitlements *entitlement.Store,
	token string,
	resolvers ...*dns.Resolver,
) http.Handler {
	return newHandler(domains, allocations, agents, entitlements, token, nil, resolvers...).authHandler()
}

func NewHandlerWithSyncStatus(domains *domain.Store, allocations *allocation.Store, agents *agentregistry.Store, entitlements *entitlement.Store, token string, status *DomainSyncStatus, resolvers ...*dns.Resolver) http.Handler {
	return newHandler(domains, allocations, agents, entitlements, token, status, resolvers...).authHandler()
}

func NewHandlerWithRouteReporter(ctx context.Context, domains *domain.Store, allocations *allocation.Store, agents *agentregistry.Store, entitlements *entitlement.Store, token, originIPv4Token string, status *DomainSyncStatus, reporter *backendregistry.Client, servingLeases *allocation.Store, servingAgents *agentregistry.Store, probe *dns.Handler, resolvers ...*dns.Resolver) http.Handler {
	handler := newHandler(domains, allocations, agents, entitlements, token, status, resolvers...)
	handler.servingLeases = servingLeases
	handler.servingAgents = servingAgents
	handler.probe = probe
	handler.originIPv4Token = originIPv4Token
	handler.sharedAllocations = os.Getenv("WRAPLINK_SHARED_ALLOCATIONS_ENABLED") == "true"
	handler.SetRouteReporter(reporter)
	go handler.RunRouteReporter(ctx, 10*time.Second)
	return handler.authHandler()
}

func newHandler(domains *domain.Store, allocations *allocation.Store, agents *agentregistry.Store, entitlements *entitlement.Store, token string, status *DomainSyncStatus, resolvers ...*dns.Resolver) *Handler {
	h := &Handler{
		domains:       domains,
		allocations:   allocations,
		servingLeases: allocations,
		servingAgents: agents,
		agents:        agents,
		entitlements:  entitlements,
		token:         token,
		syncStatus:    status,
		reported:      make(map[string]backendregistry.RouteActivation),
	}

	if len(resolvers) > 0 {
		h.resolver = resolvers[0]
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/dns/resolve", h.resolveDNS)
	mux.HandleFunc(originIPv4Path, h.resolveOriginIPv4)
	mux.HandleFunc(originIPv6Path, h.resolveOriginIPv6)
	mux.HandleFunc("/api/v1/dns/resolve-records", h.resolveRecords)
	mux.HandleFunc("/api/v1/agent/register", h.register)
	mux.HandleFunc("/api/v1/agent/poll", h.poll)
	mux.HandleFunc("/api/v1/agent/heartbeat", h.heartbeat)
	mux.HandleFunc("/api/v1/agent/report", h.report)
	mux.HandleFunc("/api/v1/agents", h.agentsList)
	mux.HandleFunc("/api/v1/access/allowed-ips", h.allowedIPs)
	mux.HandleFunc("/api/v1/domains", h.domainsList)
	mux.HandleFunc("/api/v1/domains/sync-status", h.domainSyncStatus)
	mux.HandleFunc("/api/v1/dns/probe", h.dnsProbe)
	mux.HandleFunc("/api/v1/leases", h.handleListLeases)

	h.router = mux
	return h
}

// SetRouteReporter configures durable backend state synchronization. The periodic
// reconciler retries reports after temporary backend failures.
func (h *Handler) SetRouteReporter(client *backendregistry.Client) {
	h.backendRoutes = client
}

// SyncActiveRoutes serializes activation and withdrawal reports. The last
// acknowledged identity is retained until a withdrawal succeeds, so temporary
// backend outages cannot silently lose a deactivation event.
func (h *Handler) SyncActiveRoutes(ctx context.Context) {
	if h.backendRoutes == nil {
		return
	}
	h.reportMu.Lock()
	defer h.reportMu.Unlock()
	now := time.Now().UTC()
	current := make(map[string]backendregistry.RouteActivation)
	for _, lease := range h.allocations.List() {
		if lease.Type != allocation.TypeRoute || lease.State != allocation.StateActive || lease.Generation <= 0 ||
			(!lease.ExpiresAt.IsZero() && !lease.ExpiresAt.After(now)) {
			continue
		}
		current[lease.Domain] = backendregistry.RouteActivation{
			Domain:     lease.Domain,
			AgentID:    lease.AgentID,
			PublicIP:   lease.Address,
			Generation: lease.Generation,
			Active:     true,
		}
	}
	for domain, previous := range h.reported {
		if current[domain] == previous {
			continue
		}
		previous.Active = false
		if err := h.backendRoutes.ReportRouteActivation(ctx, previous); err != nil {
			if errors.Is(err, backendregistry.ErrStaleAssignment) {
				delete(h.reported, domain)
				continue
			}
			log.Printf("backend route deactivation sync failed domain=%s generation=%d: %v", domain, previous.Generation, err)
			continue
		}
		delete(h.reported, domain)
	}
	for domain, active := range current {
		// Refresh unchanged activations before the backend soft-state TTL expires.
		if previous, ok := h.reported[domain]; ok && previous != active {
			continue
		}
		if err := h.backendRoutes.ReportRouteActivation(ctx, active); err != nil {
			log.Printf("backend route activation sync failed domain=%s generation=%d: %v", domain, active.Generation, err)
			continue
		}
		h.reported[domain] = active
	}
}

func (h *Handler) RunRouteReporter(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		h.SyncActiveRoutes(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (h *Handler) authHandler() http.Handler { return h.auth(h.router) }

func (h *Handler) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		originPath := r.URL.Path == originIPv4Path || r.URL.Path == originIPv6Path
		if originPath && h.originIPv4Token != "" && auth == "Bearer "+h.originIPv4Token {
			next.ServeHTTP(w, r)
			return
		}
		requiresToken := h.token != "" || (originPath && h.originIPv4Token != "")
		if requiresToken && (h.token == "" || auth != "Bearer "+h.token) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func requireEdgeQuota(w http.ResponseWriter, r *http.Request) bool {
	if os.Getenv("WRAPLINK_REQUIRE_SHARED_EDGE_QUOTA") != "true" || r.Header.Get("X-WrapLink-Edge-Quota") == "v1" {
		return true
	}
	writeJSON(w, http.StatusUpgradeRequired, map[string]any{"error": "shared edge quota capability required"})
	return false
}

func (h *Handler) register(w http.ResponseWriter, r *http.Request) {
	if !requireEdgeQuota(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid request body"})
		return
	}

	req.AgentID = strings.TrimSpace(req.AgentID)
	req.Region = strings.TrimSpace(req.Region)
	if req.AgentID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "agent_id is required"})
		return
	}
	if req.Capacity.SNI < 0 || req.Capacity.Route < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "capacity cannot be negative"})
		return
	}
	if req.Capacity.SNI == 0 && req.Capacity.Route == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "at least one capacity must be greater than zero"})
		return
	}

	agent := h.agents.Upsert(req.AgentID, req.Region, req.Capacity)
	observedIP, _, splitErr := net.SplitHostPort(r.RemoteAddr)
	if splitErr != nil {
		observedIP = r.RemoteAddr
	}
	h.agents.SetDiagnostics(req.AgentID, req.Diagnostics, observedIP)
	agent, _ = h.agents.Get(req.AgentID)
	writeJSON(w, http.StatusOK, RegisterResponse{OK: true, Agent: agent})
}

func (h *Handler) poll(w http.ResponseWriter, r *http.Request) {
	if !requireEdgeQuota(w, r) {
		return
	}
	if h.sharedAllocations {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "allocations are managed by backend"})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req PollRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid request body"})
		return
	}

	req.AgentID = strings.TrimSpace(req.AgentID)
	if req.AgentID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "agent_id is required"})
		return
	}
	if req.Available.SNI < 0 || req.Available.Route < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "available capacity cannot be negative"})
		return
	}

	agent, registered := h.agents.Touch(req.AgentID)
	if !registered {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "agent must register before polling"})
		return
	}

	if h.probe != nil && h.probe.Guard.Excluded(req.AgentID) {
		writeJSON(w, 200, PollResponse{Revision: h.allocations.Revision()})
		return
	}
	sniAvailable := min(req.Available.SNI, agent.Capacity.SNI)
	routeAvailable := min(req.Available.Route, agent.Capacity.Route)
	leases := h.allocations.Poll(req.AgentID, sniAvailable, routeAvailable)

	writeJSON(w, http.StatusOK, PollResponse{
		Revision: h.allocations.Revision(),
		Leases:   leases,
	})
}

func (h *Handler) heartbeat(w http.ResponseWriter, r *http.Request) {
	if !requireEdgeQuota(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req HeartbeatRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid request body"})
		return
	}

	req.AgentID = strings.TrimSpace(req.AgentID)
	if req.AgentID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "agent_id is required"})
		return
	}

	entitlementRevision, grants := h.entitlementDelta(req.EntitlementRevision)
	entitlementEnforced := h.entitlements != nil
	var blockedDomains []string
	var gamingPolicies map[string]string
	var hijackAll bool
	if h.domains != nil && h.syncStatus.PoliciesAvailable() {
		blockedDomains, gamingPolicies, hijackAll = h.domains.EdgePolicy()
	}

	_, registered := h.agents.Touch(req.AgentID)
	if !registered {
		writeJSON(w, http.StatusOK, HeartbeatResponse{
			BlockedDomains:      blockedDomains,
			OK:                  true,
			Registered:          false,
			Revision:            h.allocations.Revision(),
			ReleaseLeaseIDs:     req.LeaseIDs,
			EntitlementEnforced: entitlementEnforced,
			EntitlementRevision: entitlementRevision,
			Entitlements:        grants,
		})
		return
	}

	releases := req.LeaseIDs
	if !h.sharedAllocations && h.probe != nil && h.probe.Guard.Excluded(req.AgentID) {
		writeJSON(w, 200, HeartbeatResponse{OK: true, Registered: true, ReleaseLeaseIDs: req.LeaseIDs, EntitlementEnforced: true})
		return
	}
	if !h.sharedAllocations {
		releases = h.allocations.Heartbeat(req.AgentID, req.LeaseIDs)
	}
	writeJSON(w, http.StatusOK, HeartbeatResponse{
		BlockedDomains:      blockedDomains,
		OK:                  true,
		Registered:          true,
		GamingPolicies:      gamingPolicies,
		GamingHijackAll:     hijackAll,
		Revision:            h.allocations.Revision(),
		ReleaseLeaseIDs:     releases,
		EntitlementEnforced: entitlementEnforced,
		EntitlementRevision: entitlementRevision,
		Entitlements:        grants,
	})
}

func (h *Handler) entitlementDelta(agentRevision uint64) (uint64, []entitlement.Grant) {
	if h.entitlements == nil {
		return 0, nil
	}

	revision, grants := h.entitlements.AccessSnapshot()
	if revision == agentRevision {
		return revision, nil
	}
	return revision, grants
}

func (h *Handler) report(w http.ResponseWriter, r *http.Request) {
	if h.sharedAllocations {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "allocations are managed by backend"})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req ReportRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid request body"})
		return
	}

	req.AgentID = strings.TrimSpace(req.AgentID)
	req.LeaseID = strings.TrimSpace(req.LeaseID)
	if req.AgentID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "agent_id is required"})
		return
	}
	if req.LeaseID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "lease_id is required"})
		return
	}
	if h.probe != nil && h.probe.Guard.Excluded(req.AgentID) {
		writeJSON(w, 409, map[string]string{"error": "agent excluded"})
		return
	}
	if _, registered := h.agents.Touch(req.AgentID); !registered {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "agent must register before reporting"})
		return
	}

	if !req.Success {
		if !h.allocations.FailWithGeneration(req.LeaseID, req.AgentID, req.Generation) {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "lease failure report rejected"})
			return
		}
		writeJSON(w, http.StatusOK, ReportResponse{OK: true})
		return
	}

	ok := h.allocations.ActivateWithGeneration(req.LeaseID, req.AgentID, req.Address, req.SNI, req.RouteID, req.Generation, req.AddressIPv6)
	if !ok {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "lease activation rejected"})
		return
	}
	// The periodic reporter serializes activation and withdrawal. Avoid
	// racing an in-flight deactivation with an immediate activation report.
	writeJSON(w, http.StatusOK, ReportResponse{OK: true})
}

func (h *Handler) domainsList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, h.domains.List())
}

func (h *Handler) agentsList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.token == "" && h.servingAgents != h.agents {
		http.Error(w, "diagnostics require an API token", 503)
		return
	}
	writeJSON(w, http.StatusOK, AgentsResponse{Agents: h.servingAgents.List()})
}

func (h *Handler) handleListLeases(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.token == "" && h.servingLeases != h.allocations {
		http.Error(w, "diagnostics require an API token", 503)
		return
	}
	writeJSON(w, http.StatusOK, LeasesResponse{
		Revision: h.servingLeases.Revision(),
		Leases:   h.servingLeases.List(),
	})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// SetDomainSyncStatus connects the live sync tracker to the API handler.
func (h *Handler) domainSyncStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.syncStatus == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "sync status unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, h.syncStatus.Snapshot())
}

// allowedIPs is protected by the existing control API bearer authentication.
func (h *Handler) allowedIPs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.token == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "diagnostics require an API token"})
		return
	}
	if h.entitlements == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enforced": false, "fresh": false, "revision": 0, "allowed_ips": []any{}})
		return
	}
	revision, fresh, grants := h.entitlements.InspectAccess()
	writeJSON(w, http.StatusOK, map[string]any{
		"enforced":    true,
		"fresh":       fresh,
		"revision":    revision,
		"count":       len(grants),
		"allowed_ips": grants,
	})
}

func (h *Handler) dnsProbe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", 405)
		return
	}
	if h.token == "" || h.probe == nil || h.entitlements == nil || h.syncStatus == nil {
		http.Error(w, "probe unavailable", 503)
		return
	}
	var input struct{ IP, Name, Type string }
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&input) != nil {
		http.Error(w, "invalid input", 400)
		return
	}
	ip := net.ParseIP(input.IP)
	typ := mdns.StringToType[strings.ToUpper(input.Type)]
	if _, ok := mdns.IsDomainName(input.Name); !ok || ip == nil || ip.IsLoopback() || (typ != mdns.TypeA && typ != mdns.TypeAAAA && typ != mdns.TypeHTTPS && typ != mdns.TypeSVCB) {
		http.Error(w, "invalid client, domain or type", 400)
		return
	}
	result := h.probe.Probe(ip, input.Name, typ)
	status := h.syncStatus.Snapshot()
	result["policy_revision"] = status["backend_revision"]
	result["last_success"] = status["last_success"]
	result["policy_available"] = h.syncStatus.PoliciesAvailable()
	writeJSON(w, 200, result)
}
