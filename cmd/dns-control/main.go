package main

import (
	"context"
	"flag"
	"github.com/wraplink/dns-control/internal/protection"
	"log"
	"os"
	"strconv"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/wraplink/dns-control/internal/agentregistry"
	"github.com/wraplink/dns-control/internal/alertreport"
	"github.com/wraplink/dns-control/internal/allocation"
	"github.com/wraplink/dns-control/internal/api"
	"github.com/wraplink/dns-control/internal/backendregistry"
	"github.com/wraplink/dns-control/internal/config"
	"github.com/wraplink/dns-control/internal/dns"
	"github.com/wraplink/dns-control/internal/domain"
	"github.com/wraplink/dns-control/internal/entitlement"
	"github.com/wraplink/dns-control/internal/queryreport"
)

var alerts = alertreport.FromEnv("dns-control")

func reportAlert(code, summary string) {
	go func() { _ = alerts.Send(code, "error", summary) }()
}

func main() {
	configFile := flag.String("config", "config.yaml", "path to configuration file")
	flag.Parse()

	cfg, err := config.Load(*configFile)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	if err := protection.Start(context.Background(), "dns", cfg.Node.ID, cfg.Backend.URL, cfg.Backend.ControlKey); err != nil {
		log.Fatalf("content protection configuration: %v", err)
	}
	log.Printf("dns-control starting")
	log.Printf("dns: listen %s upstream=%v ttl=%d", cfg.DNS.Listen, cfg.DNS.Upstream, cfg.DNS.TTL)
	log.Printf("api: listen %s", cfg.API.Listen)

	domainStore, err := domain.NewStore(nil)
	if err != nil {
		log.Fatalf("create domain store: %v", err)
	}

	allocationStore := allocation.NewStore(cfg.Agent.LeaseDuration)
	agentStore := agentregistry.NewStore()
	// Explicit opt-in until the Backend snapshot endpoint is deployed.
	authoritativeAgents := os.Getenv("WRAPLINK_BACKEND_AGENT_SNAPSHOT_ENABLED") == "true"
	dnsAgentStore := agentStore
	if authoritativeAgents {
		// DNS answers use an isolated Backend-owned health view; local agent
		// polling must not refresh authoritative heartbeat timestamps.
		dnsAgentStore = agentregistry.NewStore()
	}
	if authoritativeAgents && (!cfg.Backend.Enabled() || !cfg.Node.Enabled()) {
		log.Fatal("backend agent snapshot synchronization requires backend and DNS node registration to be enabled")
	}
	sharedAllocations := os.Getenv("WRAPLINK_SHARED_ALLOCATIONS_ENABLED") == "true"
	dnsAllocationStore := allocationStore
	if sharedAllocations {
		if !authoritativeAgents || !cfg.Backend.Enabled() || !cfg.Node.Enabled() {
			log.Fatal("shared allocations require backend, node registration and authoritative agent snapshots")
		}
		dnsAllocationStore = allocation.NewStore(cfg.Agent.LeaseDuration)
		client := allocation.SnapshotClient{BaseURL: cfg.Backend.URL, ControlKey: cfg.Backend.ControlKey}
		go func() {
			if err := client.Run(context.Background(), dnsAllocationStore, 5*time.Second, 15*time.Second); err != nil {
				log.Fatalf("shared allocation synchronization: %v", err)
			}
		}()
		log.Printf("shared allocation synchronization enabled interval=5s max_stale=15s")
	}
	guard := new(dns.NodeGuard)
	syncStatus := &api.DomainSyncStatus{Enabled: cfg.Backend.Enabled() && cfg.Node.Enabled(), MaxAge: 2*cfg.Node.RegisterInterval + 20*time.Second}

	var entitlementStore *entitlement.Store
	if cfg.Backend.Enabled() {
		entitlementStore = entitlement.NewStore(cfg.Backend.EntitlementMaxStale)
		backendClient := entitlement.NewClient(cfg.Backend.URL, cfg.Backend.ControlKey)

		refreshEntitlements(backendClient, entitlementStore)
		go runEntitlementSync(
			backendClient,
			entitlementStore,
			cfg.Backend.EntitlementRefreshInterval,
		)

		log.Printf(
			"backend entitlement sync enabled url=%s interval=%s max_stale=%s",
			cfg.Backend.URL,
			cfg.Backend.EntitlementRefreshInterval,
			cfg.Backend.EntitlementMaxStale,
		)

		if cfg.Node.Enabled() {
			registryClient := backendregistry.NewClient(
				cfg.Backend.URL,
				cfg.Backend.ControlKey,
			)
			registryClient.Policy = func(disabled bool, blocked, excluded []string) {
				guard.Update(disabled, blocked, 2*cfg.Node.RegisterInterval+20*time.Second, excluded...)
			}
			if authoritativeAgents {
				refreshAgentSnapshot(registryClient, dnsAgentStore)
				go runAgentSnapshotSync(registryClient, dnsAgentStore, cfg.Agent.ReconcileInterval)
			}
			registration := backendregistry.RegisterRequest{
				ID:        cfg.Node.ID,
				Region:    cfg.Node.Region,
				Addresses: append([]string(nil), cfg.Node.PublicDNS...),
			}
			registerDNSControl(registryClient, registration, domainStore, allocationStore, syncStatus)
			go runDNSControlRegistration(
				registryClient,
				registration,
				cfg.Node.RegisterInterval,
				domainStore,
				allocationStore,
				syncStatus,
			)
			log.Printf(
				"backend DNS registration enabled id=%s region=%s addresses=%v interval=%s",
				cfg.Node.ID,
				cfg.Node.Region,
				cfg.Node.PublicDNS,
				cfg.Node.RegisterInterval,
			)
		} else {
			log.Printf("backend DNS registration disabled; node.public_dns is empty")
		}
	} else {
		log.Printf("backend entitlement sync disabled; managed DNS policies are not client-gated")
	}

	resolver := dns.NewResolver(cfg.DNS.Upstream)
	if cfg.DNS.ParentURL != "" {
		resolver.SetParent(cfg.DNS.ParentURL, cfg.DNS.ParentToken)
	}
	if cfg.DNS.OriginAgentURL != "" && cfg.DNS.OriginAgentToken != "" {
		resolver.SetOriginAgent(cfg.DNS.OriginAgentURL, cfg.DNS.OriginAgentToken)
		log.Printf("dns: agent origin resolution enabled url=%s", cfg.DNS.OriginAgentURL)
	}
	resolver.SetGamingEdges(cfg.DNS.GamingEdgeURLs, cfg.DNS.OriginAgentToken)
	dnsHandler := dns.NewHandler(
		resolver,
		domainStore,
		dnsAllocationStore,
		entitlementStore,
		cfg.DNS.TTL,
		dnsAgentStore,
	)
	dnsHandler.SetPolicyAvailability(syncStatus.PoliciesAvailable)
	dnsHandler.SetAgentMaxAge(cfg.Agent.OfflineAfter)
	dnsHandler.SetAllowLoopbackQueries(cfg.DNS.AllowLoopbackQueries)
	if cfg.Backend.Enabled() && cfg.Node.Enabled() {
		dnsHandler.Guard = guard
		dnsHandler.SelectEdge = backendregistry.NewClient(cfg.Backend.URL, cfg.Backend.ControlKey).SelectEdge
		activity := new(queryreport.Activity)
		dnsHandler.ObserveActivity = activity.Observe
		go activity.Run(context.Background(), cfg.Backend.URL, cfg.Backend.ControlKey, cfg.Node.ID)
	}
	var servingHandler mdns.Handler = dnsHandler
	if cfg.Backend.Enabled() && cfg.Node.Enabled() && os.Getenv("WRAPLINK_DNS_QUERY_REPORT_ENABLED") == "true" {
		reporter := queryreport.New(cfg.Backend.URL, cfg.Backend.ControlKey, cfg.Node.ID, 8192)
		if dir := os.Getenv("WRAPLINK_DNS_QUERY_SPOOL_DIR"); dir != "" {
			maxBytes := int64(64 << 20)
			if raw := os.Getenv("WRAPLINK_DNS_QUERY_SPOOL_MAX_BYTES"); raw != "" {
				parsed, err := strconv.ParseInt(raw, 10, 64)
				if err != nil || parsed <= 0 {
					log.Fatal("invalid WRAPLINK_DNS_QUERY_SPOOL_MAX_BYTES")
				}
				maxBytes = parsed
			}
			spool, err := queryreport.NewSpool(dir, maxBytes)
			if err != nil {
				log.Fatalf("initialize DNS query spool: %v", err)
			}
			reporter.SetSpool(spool)
			log.Printf("dns query reporting disk spool enabled dir=%s max_bytes=%d", dir, maxBytes)
		}
		go reporter.Run(context.Background())
		go logDNSQueryReportStats(reporter, time.Minute)
		servingHandler = queryreport.Handler{Next: dnsHandler, Reporter: reporter}
		log.Printf("dns query reporting enabled controller=%s", cfg.Node.ID)
	}
	dnsServer := dns.NewServer(cfg.DNS.Listen, servingHandler)
	if cfg.DNS.TLSListen != "" {
		if err := dnsServer.EnableTLS(cfg.DNS.TLSListen, cfg.DNS.TLSCertFile, cfg.DNS.TLSKeyFile); err != nil {
			log.Fatal(err)
		}
	}

	var routeReporter *backendregistry.Client
	if !sharedAllocations && cfg.Backend.Enabled() && cfg.Node.Enabled() {
		routeReporter = backendregistry.NewClient(cfg.Backend.URL, cfg.Backend.ControlKey)
	}
	apiHandler := api.NewHandlerWithRouteReporter(
		context.Background(),
		domainStore,
		allocationStore,
		agentStore,
		entitlementStore,
		cfg.Agent.Token,
		cfg.API.OriginIPv4Token,
		syncStatus,
		routeReporter, dnsAllocationStore, dnsAgentStore, dnsHandler,
		resolver,
	)
	apiServer := api.NewServer(cfg.API.Listen, apiHandler)

	go runReconciler(
		allocationStore,
		agentStore,
		cfg.Agent.OfflineAfter,
		cfg.Agent.ReconcileInterval,
	)

	errCh := make(chan error, 2)
	go func() { errCh <- dnsServer.Start() }()
	go func() { errCh <- apiServer.Start() }()

	if err := <-errCh; err != nil {
		log.Fatal(err)
	}
}

func runEntitlementSync(
	client *entitlement.Client,
	store *entitlement.Store,
	interval time.Duration,
) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for range ticker.C {
		refreshEntitlements(client, store)
	}
}

func refreshEntitlements(
	client *entitlement.Client,
	store *entitlement.Store,
) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	snapshot, err := client.Fetch(ctx)
	if err != nil {
		log.Printf("backend entitlement refresh failed: %v", err)
		reportAlert("entitlement_sync_failed", "Backend entitlement refresh failed")
		return
	}

	store.Replace(snapshot)
	log.Printf(
		"backend entitlements refreshed count=%d generated_at=%s",
		store.Count(),
		snapshot.GeneratedAt.Format(time.RFC3339),
	)
}

func runDNSControlRegistration(
	client *backendregistry.Client,
	registration backendregistry.RegisterRequest,
	interval time.Duration,
	domains *domain.Store,
	allocations *allocation.Store,
	status *api.DomainSyncStatus,
) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for range ticker.C {
		registerDNSControl(client, registration, domains, allocations, status)
	}
}

func registerDNSControl(
	client *backendregistry.Client,
	registration backendregistry.RegisterRequest,
	domains *domain.Store,
	allocations *allocation.Store,
	status *api.DomainSyncStatus,
) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := client.Register(ctx, registration); err != nil {
		log.Printf("backend DNS registration failed: %v", err)
		status.Record(0, 0, err)
		reportAlert("backend_registration_failed", "Backend DNS registration failed")
		return
	}
	refreshDomainPolicies(client, domains, allocations, status)
}

func runReconciler(
	allocations *allocation.Store,
	agents *agentregistry.Store,
	offlineAfter time.Duration,
	interval time.Duration,
) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	reconcile := func() {
		requeued := allocations.ReconcileExpired()
		offline := agents.MarkOfflineBefore(
			time.Now().UTC().Add(-offlineAfter),
		)

		if requeued > 0 || offline > 0 {
			log.Printf(
				"control-plane: reconciled expired_leases=%d offline_agents=%d",
				requeued,
				offline,
			)
		}
	}

	reconcile()
	for range ticker.C {
		reconcile()
	}
}

func refreshDomainPolicies(client *backendregistry.Client, domains *domain.Store, allocations *allocation.Store, status *api.DomainSyncStatus) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	snapshot, err := client.FetchDomains(ctx)
	if err != nil {
		log.Printf("backend domain policy sync failed: %v", err)
		reportAlert("domain_policy_sync_failed", "Backend domain policy sync failed")
		status.Record(0, 0, err)
		return
	}
	snapshot.Edge.Revision = snapshot.Revision
	if err := domains.Publish(snapshot.Domains, snapshot.ManagedBlocks, snapshot.GamingStrategy, snapshot.Edge); err != nil {
		log.Printf("backend domain policy validation failed: %v", err)
		status.Record(0, 0, err)
		return
	}
	allocations.ReconcilePolicies(snapshot.Domains)
	status.Record(snapshot.Revision, len(snapshot.Domains), nil)
	log.Printf("backend domain policies synchronized revision=%d count=%d", snapshot.Revision, len(snapshot.Domains))
}

func runAgentSnapshotSync(client *backendregistry.Client, store *agentregistry.Store, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		refreshAgentSnapshot(client, store)
	}
}

func refreshAgentSnapshot(client *backendregistry.Client, store *agentregistry.Store) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	snapshot, err := client.FetchAgents(ctx)
	if err != nil {
		log.Printf("backend agent snapshot refresh failed (existing health retained): %v", err)
		return
	}
	if store.ReplaceVersionedSnapshot(snapshot.Revision, snapshot.Agents) {
		log.Printf("backend agent snapshot synchronized revision=%d agents=%d", snapshot.Revision, len(snapshot.Agents))
	}
}

// logDNSQueryReportStats reports cumulative delivery health without logging
// query names or client identifiers.
func logDNSQueryReportStats(reporter *queryreport.Reporter, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		log.Printf("dns query reporting stats delivered=%d failed_batches=%d dropped=%d pending=%d",
			reporter.Delivered(), reporter.FailedBatches(), reporter.Dropped(), reporter.Pending())
	}
}
