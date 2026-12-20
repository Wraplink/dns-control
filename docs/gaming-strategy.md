# Gaming DNS strategy

The backend owns one strategy on the domain policy revision. Admin → Network → Domain policies updates it using domains_save. The authenticated domain snapshot carries gaming_dns_strategy. Missing values and static deployments use selective. Unknown values reject publication and do not renew freshness. No new environment variable or local file replacement is needed.

Authorization, freshness, matching blocks and content controls (including safe search) precede routing. Within the client's scope, choose exact, most specific wildcard, then nearest parent. The existing wildcard matcher compares literal count, star count and lexical order. An unscoped policy applies across modes. Developer and Proxy do not use the Gaming fallback.

| Policy | Previous Gaming | Selective | Hijack All |
|---|---|---|---|
| Normal | Ordinary | Ordinary | Ordinary |
| Hijack | Dynamic | Managed SNI | Managed SNI |
| Full Route | Dynamic | Assigned route | Assigned route |
| Specific IP | Dynamic | Configured address | Configured address |
| Block | REFUSED | REFUSED | REFUSED |
| No match | Dynamic | Ordinary | Dynamic |

Ordinary queries use the normal upstream path. Dynamic addresses come from healthy advertised SNI agents with dynamic capability, excluding route IPs. The Gaming origin pool checks existence and aliases separately. Managed SNI uses its active lease and can synthesize AAAA from a successful NODATA response with an eligible IPv6 edge. An unavailable route returns SERVFAIL. A mismatched route or fixed address family returns NODATA. Gaming redirects suppress HTTPS, SVCB and ANY hints. No global IPv6 switch is required.

## Deployment and recovery

1. Record the revision, route generations, agent health, query spool depth, journal offsets and outstanding reservations. Back up the database. Apply backend migration 138 before upgrading the backend. It adds one defaulted column and leaves policies, allocations and accounts intact.
2. Drain traffic or use an isolated pool during the DNS Control and edge-agent cutover. Roll upgraded agents first. With old DNS Control they reject dynamic forwarding, so old cached answers can temporarily fail. Old agents ignore new heartbeat fields and can still admit direct dynamic traffic. Keep them out of service. Upgrade all controllers and verify policy freshness, revision and the next registered heartbeat before returning nodes to service.
3. Upgrade Web last. Verify Selective with an authorized client and a direct TLS probe against a dynamic edge. Verify managed TLS, fixed addresses and acknowledged TCP/UDP routes separately. Enable Hijack All only with healthy dynamic-capable agents and trusted origin endpoints. Check each controller and allow at least a sync and heartbeat interval. Dynamic answers have a 10-second TTL cap. Managed and ordinary answers can persist longer. Flush caches or wait for their observed TTLs.
4. Switching to Selective closes dynamic streams on policy receipt. Reconnect affected clients. Check session termination, journal replay and reservation settlement. Keep durable volumes and agent IDs intact. Never clear the query spool, usage outbox or reservations to recover connectivity.
5. For rollback first select Selective and verify convergence. Drain mixed pools. Roll back Web and backend as needed, retaining the additive column. Upgraded controllers default to Selective without the field. Downgrading controllers restores the historical bypass, and downgrading agents removes the new gate. Keep affected nodes isolated until the compatible release is restored. Only run the down migration after all readers have been downgraded. Record the chosen strategy before dropping it.

## EA Sports FC and PS5 acceptance

Commit 51d78d1 added managed AAAA synthesis. c58e21d changed Gaming to synthesize healthy SNI sets by default. PR 61 restored Normal exceptions but left Full Route, Hijack and Specific IP on the dynamic path. TLS SNI on TCP/443 cannot transport arbitrary TCP, STUN, game UDP or QUIC. A DNS redirect to such an edge is a plausible failure mechanism. No game-specific domain or client failure is established by these changes.

On a supported physical PS5, record game version, region, NAT type, network family and UTC time. Use the same account, network and backend revision for baseline ordinary DNS, Selective and an isolated Hijack All comparison. Clear cached answers and restart the game between runs. Check PSN sign-in, EA login, menus, matchmaking, joining a friend, a full online match, voice, reconnect and a second match. Repeat on IPv4 and dual stack, with IPv6-only origins and absent IPv6 edges covered by controlled probes where available.

Correlate authorized DNS reports by time, name, type, response code, resolution mode and returned addresses with agent sessions and route acknowledgements. Compare CNAME chains, A/AAAA, HTTPS/SVCB, regional answers, latency, STUN responses, UDP flow counters and QUIC fallback. For REFUSED check grants, expiry, quota, blocks and alias protection. For SERVFAIL check freshness, resolver cooldown, lease generation, family, capacity and health. For successful DNS with failed gameplay compare the observed protocol and destination with the assigned listener. Check spool backlog before inferring a missing query. Retain redacted evidence only. Do not add speculative EA wildcards.

## Future Game Profiles

Profiles for EA Sports FC, PlayStation Network, Sea of Thieves and Brawlhalla could group references to existing policy IDs with evidence, owner, verification date and platform. Preview conflicts, scopes, protocols and route capacity before an authorized change. Shared policies remain independent of profile deletion. Keep the same precedence, revision, audit and rollback path. No runtime profile or domain list is introduced here.
