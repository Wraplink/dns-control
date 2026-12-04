# Deploy a new WrapLink DNS Control node (Debian 13)

This guide is for a **new standalone DNS Control host**. The central platform already includes its own `dns-control` service; do not start a second instance there without planning DNS and API port ownership.

## 1. Prerequisites

- Debian 13, Docker Engine, Docker Compose plugin, Git.
- Public DNS IPv4 or IPv6 assigned/forwarded to this host; inbound UDP **and** TCP port 53.
- Outbound DNS to upstream resolvers and HTTPS to the central Backend.
- Unique DNS node ID and region; Backend network control sync key; DNS Control agent token.
- Central Backend HTTPS URL accessible from this node, with its egress IPv4 permitted by the central API allowlist. The current central `api.wraplink.ir` vhost may allow **only** Edge Agent IPs; extend its allowlist explicitly for the DNS node before deploying.
- Never commit tokens to Git or expose the DNS Control management API (8080) publicly without appropriate HTTPS, IP filtering, and authentication.

## 2. Check out and configure

```bash
git clone https://github.com/Wraplink/dns-control.git /opt/wraplink/dns-control
cd /opt/wraplink/dns-control
```

On a fresh standalone checkout, run `cp config.yaml.example config.yaml` and edit the local `config.yaml`. Keep your existing config when upgrading.

The standalone `config.yaml` uses environment placeholders. Example values:

```dotenv
DNS_LISTEN=:53
DNS_UPSTREAM=1.1.1.1:53,8.8.8.8:53
API_LISTEN=127.0.0.1:8080
DNS_CONTROL_AGENT_TOKEN=<secret>
WRAPLINK_BACKEND_URL=https://api.wraplink.ir
NETWORK_CONTROL_SYNC_KEY=<secret>
NODE_ID=dns-fra-02
NODE_REGION=eu-central
NODE_PUBLIC_IP=<public-DNS-IP>
```

`DNS_UPSTREAM` is inserted into YAML as a comma-separated list (`upstream: [${DNS_UPSTREAM}]`); keep valid `IP:53` entries. The Go config loader expands environment variables before YAML parsing. Ensure the environment is actually passed to the container, not merely present in a host `.env` file.

**Important:** the current DNS Control loader uses `os.ExpandEnv`, which replaces unset variables with empty strings. Review and validate required values before starting.

## 3. Standalone Docker Compose example

Create `compose.standalone.yml`:

```yaml
services:
  dns-control:
    build: .
    restart: unless-stopped
    env_file: .env.local
    volumes:
      - ./config.yaml:/etc/dns-control/config.yaml:ro
      - dnsqueryspool:/var/lib/wraplink/dns-query-spool
    ports:
      - "53:53/udp"
      - "53:53/tcp"
    # API_LISTEN must bind to an address reachable within the container
    # if an authenticated internal API or reverse proxy is later required.
volumes:
  dnsqueryspool:
```

Copy the example variables to `.env.local`, insert actual secrets, and run `chmod 600 .env.local`. To enable DNS query reporting after deploying compatible Backend ingestion and DNS-Control versions, add `WRAPLINK_DNS_QUERY_REPORT_ENABLED=true`, `WRAPLINK_DNS_QUERY_SPOOL_DIR=/var/lib/wraplink/dns-query-spool`, and optionally `WRAPLINK_DNS_QUERY_SPOOL_MAX_BYTES=67108864` to `.env.local`. The named volume preserves persisted batches across container recreation; do not run `docker compose down -v`. The image provisions the spool directory for UID 10001. See [query reporting operations](dns-query-reporting-operations.md) for recovery testing and limitations. In this Compose example the management API is **not published**. If API access is required, design a private network or authenticated HTTPS reverse proxy first; do not publish `8080:8080` directly.

## 4. Deploy

```bash
docker compose -f compose.standalone.yml config --quiet
docker compose -f compose.standalone.yml up -d --build
docker compose -f compose.standalone.yml ps
docker compose -f compose.standalone.yml logs --tail=100 -f dns-control
```

Check for existing DNS listeners before deploying: `ss -lntup | grep ':53 '`. Disable/reconfigure conflicting services deliberately; do not indiscriminately disable system DNS.

## 5. Validate

```bash
dig @127.0.0.1 example.com A
dig +tcp @127.0.0.1 example.com A
```

DNS responses may be refused for clients without entitlements; verify behavior with an authorized client. On the central Backend, verify that the new node ID registers, heartbeats, and advertises the expected public DNS address. Check logs for sync/auth errors, upstream DNS failures, and lease reconciliation issues.

## 6. Common issues

- No registration: check central Backend URL, token, HTTPS trust, Nginx IP allowlist, and connectivity.
- DNS timeouts: check both UDP/TCP 53 forwarding and upstream resolver egress.
- Agent API unauthorized: verify `DNS_CONTROL_AGENT_TOKEN`; do not print it.
- Unexpected empty YAML values: check environment injection and placeholder expansion.
- Multiple DNS nodes: use unique `NODE_ID` and advertise only IPs actually routed to each host.

Production deployments should implement certificate renewal and restrictive firewall rules for any additional HTTPS API hostnames.

## Backend-authoritative agent snapshots

After upgrading Backend and Edge Agents, verify the Backend `network_agent_health` table contains fresh online agent heartbeats. Then add `WRAPLINK_BACKEND_AGENT_SNAPSHOT_ENABLED=true` to the DNS Control container environment (not only an unpassed host shell variable) and recreate DNS Control. Leave unset/false during initial deployment or rollback. Snapshot pages must share one revision; investigate synchronization errors before switching traffic. See [coordinated rollout](https://github.com/Wraplink/backend/blob/master/docs/agent-registry-rollout.md).

## Backend Full Route authentication

Set `DNS_CONTROL_API_TOKEN` to the same secret in Backend and DNS Control.
DNS Control reads it as `api.origin_ipv4_token` and accepts it on
`POST /api/v1/dns/origin-ipv4` and `POST /api/v1/dns/origin-ipv6`. Existing agent clients can continue using `agent.token` for both endpoints and other management endpoints.

## Optional Edge Agent origin resolver (experimental; do not enable until integration verified)

DNS Control can delegate management origin lookups (including
`POST /api/v1/dns/origin-ipv4`, `POST /api/v1/dns/origin-ipv6`, and `POST /api/v1/dns/resolve`) to a
**statically configured** Edge Agent. The configured origin resolver supplies the AAAA lookup for SNI hijack. The option is disabled by default.

### 1. Configure the agent and secure transport

Deploy a compatible Edge Agent containing the optional `origin_dns`
endpoint. The agent listens on plain HTTP at `127.0.0.1:9092` by default.
Provide a **TLS-terminating reverse proxy** reachable from DNS Control,
restricted to the DNS Control source IP. Do not expose port 9092 directly
or route this endpoint through the public client DNS service. The proxy
must preserve `Authorization` and `Content-Type`.

The Edge Agent must use independent upstream DNS servers (not WrapLink DNS
Control), with outbound TCP/53 permitted. The origin DNS bearer token must
be a distinct random secret of at least 32 characters, shared **only**
between DNS Control and the designated Edge Agent.

### 2. Configure DNS Control

In the DNS Control host's untracked `.env.local`:

```dotenv
DNS_ORIGIN_AGENT_TOKEN=<generate-a-unique-secret>
```

The shipped `config.yaml` now contains the default URL below. Keep it unchanged if this is your designated origin-resolver host:

```yaml
  origin_agent_url: "https://edge-resolver.wraplink.ir"
  origin_agent_token: "${DNS_ORIGIN_AGENT_TOKEN}"
```

Replace the URL if the designated agent HTTPS reverse proxy uses a different hostname. With an empty `DNS_ORIGIN_AGENT_TOKEN`, delegation remains disabled and local upstreams remain in use. The
configuration accepts an HTTPS origin with no path, query, or credentials.
The environment variable alone does nothing unless the YAML fields are
uncommented and the variable is passed to the DNS Control process.

Recreate DNS Control after changing its environment or configuration:

```bash
docker compose -f compose.standalone.yml config --quiet
docker compose -f compose.standalone.yml up -d --force-recreate dns-control
docker compose -f compose.standalone.yml logs --tail=100 dns-control
```

For the central platform, edit its DNS Control configuration/mount and
Compose environment explicitly; a standalone YAML change is **not**
automatically applied to the platform's embedded DNS Control service.

### 3. Verify and roll back

Check agent endpoint HTTPS connectivity, authorization, and a known
existing origin domain through the authenticated management API before
enabling `edge.origin_dns_mode: dns_control` on any production Edge Agent.
A query for `ea.akamaihd.net` currently returns NXDOMAIN from public
resolvers; forwarding the same query to an agent does not guarantee an IP.

When agent delegation is enabled, HTTP errors, timeouts, and NXDOMAIN
do not trigger fallback to local DNS. DNS Control currently supports
**one static origin agent URL**, not per-domain or per-lease agent
selection. To roll back, comment out both `origin_agent_*` YAML fields
and recreate DNS Control; restore `edge.origin_dns_mode: local` on agents.

Related documentation:
[Edge Agent setup](https://github.com/Wraplink/edge-agent/blob/main/docs/new-agent-setup.md)
and [platform environment reference](https://github.com/Wraplink/platform/blob/main/docs/environment-variables.md).

**Release gate:** merge and deploy compatible DNS Control and Edge Agent
versions only after both CI suites and authenticated end-to-end tests pass.

## IPv6 DNS service

Bind DNS to a dual-stack listener such as `[::]:53` on Linux and allow inbound TCP and UDP port 53 over IPv6. Add reachable resolver IPs to `node.public_dns` so clients can see them on the connection page. Verify the advertised IPv6 resolver from an entitled IPv6 client. DNS ingress and the web/API reverse proxy must preserve the client source address for entitlement checks. When publishing container ports, verify native IPv6 connectivity and source preservation before advertising the resolver.

For SNI hijack, a managed AAAA query receives the healthy edge agent's IPv6 address when independent origin DNS returns an AAAA record. Full Route publishes the address family of the acknowledged assignment. Managed address answers use the edge address.

## Optional DNS over TLS for OPNsense

Point a DNS hostname such as `dns.example.net` at the DNS Control host and
obtain a certificate for that name. Configure a separate TCP listener in
the existing `dns` section:

```yaml
tls_listen: ":853"
tls_cert_file: "/run/dns-tls/fullchain.pem"
tls_key_file: "/run/dns-tls/privkey.pem"
```

Mount the PEM files read-only when running in a container. The DNS Control
process must be able to read the private key. Restart DNS Control after a
certificate renewal. Allow inbound TCP/853 and ensure the published port
preserves the client source IP. DNS Control uses that source IP for the same
entitlement checks and managed DNS policies as port 53.

In OPNsense, open **Services → Unbound DNS → DNS over TLS**. Add the DNS
Control IP as **Server IP**, set **Server Port** to `853`, and enter the
certificate hostname in **Verify CN**. Leave **Domain** blank to forward
all queries. After confirming DoT works, remove the duplicate catch-all
under Query Forwarding. The PS5 continues to use the OPNsense LAN IP as DNS.

From an entitled client, check the certificate and the DNS reply with
`kdig @185.105.239.129 +tls +tls-ca +tls-host=dns.example.net example.org A`.
Substitute your actual resolver IP and certificate hostname. For a managed
test domain, verify that the answer is the assigned edge IP.
