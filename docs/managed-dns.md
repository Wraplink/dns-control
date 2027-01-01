# Managed DNS response integrity

The parent of 47df55e synthesized A locally. That change introduced forwarding of delegated answers after selective replacement. On 68c8437 the wire regression reproduced an edge A plus a second unrelated upstream A in Answer and Additional on all five transports tested. A delegated Developer HTTPS query could also return alternate endpoints. Commit 65aa870 already prioritizes explicit Gaming policies over the unmatched strategy. No capture establishes why a production client saw a direct Google address or timed out.

## Decision path

UDP, TCP and DoT use the peer IP. Mapped IPv4 is normalized. No ECS or HTTP source header grants access. A stale, expired, conflicting or exhausted grant is refused. Optional loopback exemption skips mode selection. A stale registered policy snapshot fails closed. Applicable blocks and content protection can override routing. Exact, wildcard and parent rules are scoped to the grant, with empty scope covering all modes. Normal forwards unchanged, Specific IP and Full Route use their configured destinations. Only unmatched Gaming names in Hijack All use dynamic forwarding.

Explicit Hijack uses the selected mode throughout resolution. Gaming uses its edge pool or the origin pool. Developer with an origin pool uses delegated resolution. Legacy local A synthesis still works. Each delegated pool rotates healthy endpoints, shares a five-second deadline and cools failed endpoints for ten seconds. An origin lookup through POST /api/v1/dns/resolve deliberately returns ordinary DNS.

Managed A and AAAA keep only a reachable CNAME chain ending at an eligible edge. Conflicts and cycles fail closed. NXDOMAIN and SOA-backed NODATA retain negative status. A bare alias can be completed at the edge. Existing bare AAAA synthesis supports dual-stack edges. Missing A allocation fails with SERVFAIL when an address is required. Missing IPv6 returns empty NOERROR without an alias. HTTPS, SVCB and ANY return empty NOERROR. Removing h3 and address hints cannot disable cached Alt-Svc, independent DoH or direct UDP. Use an assigned UDP route for applications requiring it.

Shared mode requires registration and authoritative agent snapshots. A complete allocation snapshot replaces the previous view every five seconds and cannot extend lease validity past the 15-second freshness limit. Selection requires active, unexpired SNI, correct family and online, recently seen capacity. GET /api/v1/leases and /api/v1/agents read the serving stores. Inspect expiration even if a row remains listed. Mutations and the legacy reconciler retain their own stores. The edge checks the client's grant, SNI and policy independently.

## Probe and verification

Authenticated POST /api/v1/dns/probe accepts JSON with ip, name and type (A, AAAA, HTTPS or SVCB). Use the management bearer over loopback or a secure tunnel. Supply the source visible at DNS Control. Loopback input is rejected. The probe requires entitlements and performs live resolution without renewing activity or creating client query reports. It can advance round robin, affect resolver cooldown and increment protection counters. It reports a zero-based configured pool index where available, never the URL. Revision and freshness are sampled near the query and can change during refresh. Empty or null scope means all modes. Compare with actual query reports, which are optional, queued and subject to delivery delay.

Run these from DNS Control with Go 1.26 and a sibling Edge Agent checkout. The last test uses the real authenticated Edge Agent origin handler in a temporary module and needs an isolated Linux environment with 127.77.0.138 TCP port 53 free and bindable. The upstream is synthetic. No Google or console traffic is sent.

```sh
go test ./...
go test -race ./...
go vet ./...
go build ./...
bash scripts/test-edge-origin.sh ../edge-agent
```

See the Platform Gaming DNS rollout guide for deployment, capture and rollback. No schema, secret, TLS or environment change is required.

## Optional session affinity

Use only with Backend migration 149, shared allocations, authoritative agent snapshots, registered controllers and fresh entitlements. Default off preserves the per-domain NextCandidate cursor and Gaming address rotation. Update every controller before enabling in Admin → Config → Edge selection strategy.

ServeDNS reads the normalized grant and LookupEdge returns policy and settings under the same lock. Blocking, content protection, normal DNS, Specific IP and assigned Full Route keep their own paths. For explicit SNI, edge.go intersects active leases with SNI health and advertised addresses. Unmatched Gaming Hijack All also requires dynamic support. Both paths require IPv4 and select a logical ID before family filtering. Unusable IPv6 yields NOERROR with no answer or alias. Missing eligible IPv4, unresolved binding or lost backend on a miss yields SERVFAIL. Managed HTTPS, SVCB and ANY stay empty. An explicit pinned route never participates in this rotation.

The in-process cache holds up to 8,192 logical IDs for two seconds. Its key includes entitlement, normalized IP, mode, policy revision and the domain scope where applicable. A and AAAA deliberately share the ID. No personalized packet or address is cached. Every hit reconstructs the family from current eligible candidates. A miss has a two-second deadline and rechecks authorization and local readiness after selection. Restarting a controller drops this cache only. Convergence depends on snapshot intervals, the cache and client TTLs. No simultaneous cutover of already cached answers is possible.

DNS_ORIGIN_AGENT_URL and DNS_GAMING_EDGE_URLS remain authenticated origin pools. On a warm binding, a healthy configured HTTPS endpoint with a literal matching IPv4 gets first preference. Cold lookups and hostname-only endpoints retain pool selection. No endpoint is constructed from reported addresses. TLS validation, endpoint cooldown and fallback remain in force. Origin lookup region is not guaranteed to match TCP egress. Full Route uses the existing assigned destination. Verify the forwarding edge independently.

The authenticated probe reads the same selection logic without allocating a session. A prediction before first use can differ from actual placement. Compare both controllers' policy revisions, entitlement freshness, agent timestamps, active lease expiry and SNI advertisements before diagnosing family divergence.

With [CNAME-aware session affinity](cname-affinity.md) enabled, an eligible
managed address answer is flattened at the original name instead of keeping
the chain. The legacy behavior above remains the default.
