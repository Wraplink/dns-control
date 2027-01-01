# CNAME-aware session affinity

## Why scope the answer to the alias?

In the previous rewriteHijackAnswer, a managed alias could return a CNAME
followed by a session edge address owned by the terminal name. A recursive
cache could reuse that RRset when another service asked for the shared name.
TestCNAMEWorkload checks the old three-record response and the new single
record. A specific PS5 service worked after a manual policy addition. There
is no paired DNS trace, cache dump or SNI evidence proving that cache reuse,
edge choice, address family or origin geography caused that incident.

## Processing and precedence

```mermaid
flowchart TD
  Q[Packet source and fresh entitlement] --> P[Mode and policy snapshot]
  P --> B{Block or protection decision?}
  B -->|yes| D[Enforce restriction]
  B -->|no| R{Original policy}
  R -->|Normal or selective miss| N[Forward and check blocked targets]
  R -->|Route or Specific IP| F[Existing assignment or fixed address]
  R -->|Hijack or dynamic Gaming| O[Resolve original name]
  O --> C[Check answers and follow connected CNAME records]
  C -->|Blocked| D
  C -->|Malformed or over limit| X[SERVFAIL]
  C --> T{Target independently eligible?}
  T -->|yes| A[Use session scope with original lease candidates]
  T -->|no| A
  A --> S[Return only original owner with bounded TTL]
```

The target classification is diagnostic. It cannot grant access. Read columns
as the target policy and rows as the original effective policy. Block includes
applicable wildcard, parent, managed and protection denials. Exact rules take
priority over wildcard then parent for ordinary matching. The separate block
guard remains authoritative.

| Original / target | Normal | Block | Hijack | Full Route | Specific IP | Unmanaged |
|---|---|---|---|---|---|---|
| Normal / selective miss | Forward | Refuse | Forward | Forward | Forward | Forward |
| Block | Refuse | Refuse | Refuse | Refuse | Refuse | Refuse |
| Hijack | Alias | Refuse | Alias | Alias | Alias | Alias |
| Gaming Hijack All miss | Dynamic | Refuse | Dynamic | Dynamic | Dynamic | Dynamic |
| Full Route | Route | Route | Route | Route | Route | Route |
| Specific IP | Fixed | Fixed | Fixed | Fixed | Fixed | Fixed |

Route and Fixed do not resolve or expose a CNAME. They serve the explicit
assignment including TCP/UDP policy or configured IP. A direct blocked name
is always refused. Normal answers keep recursive semantics. Discovered
targets never create wildcard rules, leases or direct-query exceptions.
Neither an unmatched Selective alias nor its target inherits SNI permission.
A direct managed target uses its own eligible leases and the same entitlement
scope. Different pinned or disjoint candidate sets can preclude reuse.

Alias and Dynamic mean synthesize A or AAAA only for the question name.
No CNAME coexists with the address. Explicit managed CNAME queries receive
empty NOERROR on success to avoid caching a contradictory alias. In Gaming
Hijack All, a non-address reply containing an alias (for example TXT via CNAME)
also omits that chain and its terminal data. Test clients that need such
metadata before activation. Direct non-alias TXT answers still work. HTTPS,
SVCB and ANY retain existing hint suppression. Changed records do not carry
AD, upstream signatures or address glue. This is local policy synthesis.
Independent DNSSEC validators can reject changed signed data. A client-side
shared forwarder can still share identical question names across users.
Use isolated client caches and direct authenticated network access.

The chain walk starts at the question, compares canonical names, accepts
out-of-order links, and never follows unrelated answers or performs a
target subquery. Each hop is limited by the DNS message size and depth.
Conflicting owners, cycles and excessive depth fail closed. Block checks
cover even unrelated aliases conservatively. NXDOMAIN and upstream failure
codes survive, transport failure gives SERVFAIL. SOA-backed managed NODATA
is preserved. A bare managed link can use the existing alias lease, without
assuming an unseen target. Only observed hops can be checked. Dynamic Gaming
still requires address evidence and may check the opposite family. Missing
edge IPv6 yields NODATA, never another node or origin. The selector requires
eligible IPv4. No new support for IPv6-only nodes.

## Consistency, security and operations

```mermaid
sequenceDiagram
  participant Client
  participant DNS as DNS Control replica
  participant Origin
  participant API as Backend
  Client->>DNS: A or AAAA for alias
  DNS->>Origin: Resolve original question
  Origin-->>DNS: Recursive response
  DNS->>DNS: Check blocks, path, TTL and fresh candidates
  alt Valid local binding
    DNS->>DNS: Recheck lease, health and family
  else Missing, expired, invalidated or unhealthy
    DNS->>API: Select with grant, mode, revision and candidates
    API->>API: Reuse or apply existing failover transaction
    API-->>DNS: Eligible ID or failure
  end
  DNS-->>Client: Alias address, NODATA or error
  API-->>DNS: Policy revision or grant revocation
  DNS->>DNS: Old key unreachable or grant refused
```

No relationship survives a query. There is no relationship capacity setting,
response cache, new origin cache, Redis or schema migration. TTL is the minimum
of server limit, configured cap, link TTLs and available terminal TTL, including
zero. Gaming also caps at ten seconds. The existing two-second, 8192-entry
binding cache stores IDs by grant, IP, mode, scope and revision. A full cache
resets on insertion. Leases and advertised families are checked locally.
Backend network_edge_affinity owns selection and failover. Revisions isolate
old decisions. Before returning an edge answer, the controller rechecks the
grant, policy freshness and revision even on binding hits. A change during
resolution produces SERVFAIL so the client can retry under current policy.
Disconnect denies new queries once synchronized. Neither TTL
nor failover retracts cached addresses, migrates open connections or guarantees
instant cross-replica convergence. Test reconnect after cache expiry.

Deploy Backend, all controllers, then Web. No new environment, Compose, or
agent changes. Keep DNS_ORIGIN_AGENT_URL and DNS_GAMING_EDGE_URLS authenticated
and independent of managed DNS. Verify origin TLS, source allowlist, SNI
advertisements and lease freshness. Developer A also needs working resolution
when enabled. Never point recursive upstreams back to the policy listener.

In Admin → Config → CNAME-Aware Session Affinity, use session selection with
shared allocations. Defaults are disabled, 8 links (1–16), 30 seconds (1–300)
and diagnostics off. Existing edge_settings JSON fields are cname_enabled,
cname_depth, cname_ttl and cname_diagnostics. A save publishes a new snapshot
without restart. Check both controllers before testing. Disable first and
wait for convergence and client expiry before reverting Web, controllers and
Backend. No database downgrade. Keep the production manual entry intact.

Use authenticated probe fields and the existing query resolution mode.
The in-process dns_cname expvar map counts alias_only, hops, eligibility,
explicit exceptions, unmanaged targets, malformed paths, loops, depth limits,
binding hits/misses, observed replacements and aggregate duration_us/queries.
No new HTTP listener. Diagnostic logs contain bounded events and depths only.
A backend selection can reuse durable state. Local misses do not prove new
assignments. Correlate with Backend audit and health data for actual switches.
No relationship expiration or eviction counter applies.

## Authorized test environment only

Compare disabled and enabled on identical snapshots, fresh sessions and warm
caches. Use two controller addresses and controlled names. Repeat with TCP,
IPv4-only and dual-stack clients, and two simultaneous grants.

```sh
for resolver in "$DNS1" "$DNS2"; do
  for host in "$ALIAS" "$TARGET"; do
    for type in A AAAA CNAME HTTPS SVCB; do
      dig @"$resolver" "$host" "$type" +dnssec +noall +comments +answer +authority
    done
    dig @"$resolver" "$host" A +tcp
  done
done
curl -Iv --resolve "$ALIAS:443:$EDGE4" "https://$ALIAS/"
openssl s_client -connect "$EDGE4:443" -servername "$ALIAS" -verify_return_error </dev/null
```

Compare owner, TTL, AD, direct target policy, logical agent and upstream
counts. For SERVFAIL check chain diagnostics, snapshot revision, entitlement,
capacity and TLS. For 401/403 verify origin credentials and allowed sources.
In a disposable lab withdraw an edge, check cooldown and replacement on both
replicas, then restore and check for unwanted failback. Confirm accounting,
explicit routes and a blocked alias. Compare client and edge packet captures
before attributing resets to DNS or interception.

On PS5 record timestamp, session, controller, family and outcome for each run.

* Spotify — launch, sign in, play, switch tracks and check continuous playback.
* EA Sports FC — launch, EA sign-in, Ultimate Team, matchmaking and a full match.
* PSN — sign-in, Store, friends and multiplayer.
* YouTube — launch, sign-in, play, seek and sustain playback.

Keep the validated manual policy in the baseline. Only in an approved isolated
copy compare a second snapshot omitting global-dealer-ssl.spotify.com with the
feature both off and on. Restore the copy after each trial. A direct lookup
may still require explicit management. Never infer live compatibility from CI.

## Reproducible load check

Run `GOMAXPROCS=4 go test ./internal/dns -run TestCNAMEWorkload -count=5 -v`.
Each burst runs 1,000 independent grant IDs with ten alternating A/AAAA
queries per grant through handleHijack, a two-link DNS wire fixture, mock
HTTP transport and mock selector. Medians of five runs on four local CPUs
are below. Times are milliseconds. Bytes are cumulative allocations per
query, not resident memory. A hit means no selector call.

| Mode | Mean | P50 | P95 | P99 | QPS | Bytes | Hits | Origin calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Off | 5.127 | 0.040 | 48.220 | 106.422 | 58556 | 10396 | 90% | 10000 |
| On | 1.779 | 0.040 | 0.604 | 71.443 | 60816 | 10313 | 90% | 10000 |

Tail scheduling was noisy (enabled P95 ranged from 0.335 to 67.421 ms).
Mutex profiling identified cold binding map contention. Enabled caches
reserve space for 1,024 IDs on first use. The 8,192 bound is unchanged.
Do not extrapolate an improvement or production SLO from this fixture.
Measure network latency, origin locality, process RSS, failover and
cross-region synchronization in staging before rollout.
