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
