# Standalone WrapLink DNS Control setup (Debian 13)

This guide deploys **only DNS Control** on a dedicated host. It does **not** deploy the WrapLink platform, PostgreSQL, Backend, web, mail, or Edge Agent. An existing central Backend is required for registration, domain policies, and client entitlements.

## 1. Requirements

- Debian 13, Docker Engine, Docker Compose plugin, Git.
- A public IP routed to this server; inbound **UDP/53 and TCP/53** and outbound DNS and HTTPS.
- A unique DNS node ID and region.
- Existing Backend URL (for example `https://api.wraplink.ir`), its matching `NETWORK_CONTROL_SYNC_KEY`, and the DNS management/agent secrets where needed.
- Allow the DNS host's **outbound public IP** through the Backend's HTTPS API allowlist.
- Ensure no host service already owns port 53: `sudo ss -lntup | grep ':53 '`. Resolve any conflict deliberately; do not blindly disable the host resolver.

Do not expose the management API (8080) to the Internet. This setup publishes only client DNS ports.

## 2. Checkout

```bash
sudo mkdir -p /opt/wraplink
sudo chown "$USER":"$USER" /opt/wraplink
git clone https://github.com/Wraplink/dns-control.git /opt/wraplink/dns-control
cd /opt/wraplink/dns-control
cp config.yaml.example config.yaml
```

The **runtime configuration file is `config.yaml`**. The **secrets and substitutions are in `.env.local`**, passed into the container by Compose. A host `.env` file alone does not inject variables into a container. Do not commit either local file.

## 3. Create `.env.local`

```bash
cp .env.example .env.local
chmod 600 .env.local
nano .env.local
```

Fill in the empty secrets and public IP, and choose a unique node ID before starting. The Backend sync key must contain at least 32 characters. Generate secrets with `openssl rand -hex 32`. The control sync key **must match** the existing Backend setting; do not generate a new unrelated value. `DNS_CONTROL_AGENT_TOKEN` authenticates management agent clients; `DNS_CONTROL_API_TOKEN` is the separate Backend origin-IP API token, and must match the Backend's configured DNS Control API token if those endpoints are used.

`DNS_UPSTREAM` is expanded into `upstream: [${DNS_UPSTREAM}]`, so keep comma-separated valid resolver addresses. The YAML loader expands unset environment variables to empty strings; all referenced variables must be present in the container.

## 4. Configure `config.yaml`

The copied example is the source of truth for supported keys. Verify these entries:

```yaml
dns:
  listen: ${DNS_LISTEN}
  tls_listen: "${DNS_TLS_LISTEN}"
  tls_cert_file: "${DNS_TLS_CERT_FILE}"
  tls_key_file: "${DNS_TLS_KEY_FILE}"
  upstream: [${DNS_UPSTREAM}]
  ttl: 10
  allow_loopback_queries: true
api:
  listen: ${API_LISTEN}
  origin_ipv4_token: "${DNS_CONTROL_API_TOKEN}"
agent:
  token: "${DNS_CONTROL_AGENT_TOKEN}"
  lease_duration: 30s
  offline_after: 30s
  reconcile_interval: 5s
backend:
  url: ${WRAPLINK_BACKEND_URL}
  control_key: ${NETWORK_CONTROL_SYNC_KEY}
  entitlement_refresh_interval: 10s
  entitlement_max_stale: 1m
node:
  id: "${NODE_ID}"
  region: "${NODE_REGION}"
  public_dns:
    - "${NODE_PUBLIC_IP}"
  register_interval: 15s
```

For a **DNS-only deployment**, leave `DNS_ORIGIN_AGENT_URL` and `DNS_ORIGIN_AGENT_TOKEN` empty. Keep parent-DNS options disabled as well. No local Edge Agent is required.

## 5. Docker Compose

Use the checked-in `docker-compose.yml`; do not create a second Compose file. It publishes host UDP/TCP 53 to container 8053, mounts `config.yaml`, injects `.env.local`, and persists the query spool. The management API is not published. Keep `DNS_LISTEN=:8053` and `API_LISTEN=127.0.0.1:8080` for this setup.

## 6. Start and verify

For DNS with DNS over TLS (DoT), configure the certificate directory as described in section 8 before starting:

```bash
docker compose --env-file .env.local -f docker-compose.yml -f docker-compose.dot.yml config --quiet
docker compose --env-file .env.local -f docker-compose.yml -f docker-compose.dot.yml up -d --build
docker compose --env-file .env.local -f docker-compose.yml -f docker-compose.dot.yml ps
docker compose --env-file .env.local -f docker-compose.yml -f docker-compose.dot.yml logs --tail=100 dns-control
dig @127.0.0.1 example.org A
dig +tcp @127.0.0.1 example.org A
```

For plain DNS only (without DoT), omit `-f docker-compose.dot.yml` from these commands.

Verify that Backend registration and heartbeat for `NODE_ID` succeed, and that the advertised public address matches the reachable host IP. Test externally using an **entitled** client. Unentitled remote queries may be refused by design. A host-side loopback query through Docker port publishing may appear to originate from the Docker bridge rather than loopback; use an entitled external client for definitive testing. Check firewall, UDP/TCP 53 forwarding, Backend allowlist, sync key, and upstream egress if validation fails.

## 7. Optional DNS query reporting

Enable only when the central Backend supports DNS query ingestion:

```dotenv
WRAPLINK_DNS_QUERY_REPORT_ENABLED=true
WRAPLINK_DNS_QUERY_SPOOL_DIR=/var/lib/wraplink/dns-query-spool
WRAPLINK_DNS_QUERY_SPOOL_MAX_BYTES=67108864
```

Add these to `.env.local` and recreate the container. The named volume preserves queued batches; **never use `docker compose down -v`** unless deliberately deleting them. See [DNS query reporting operations](dns-query-reporting-operations.md).

## 8. Optional DNS over TLS (DoT)

For OPNsense or another DoT client, issue a trusted certificate for a DNS hostname pointing at this host. Mount certificate and private key read-only, ensuring UID 10001 in the container can read the key. Set the following in `.env.local`:

```dotenv
DNS_TLS_PORT=853
DNS_TLS_CERT_DIR=./dns-tls
```

Use the checked-in `docker-compose.dot.yml` override, which configures the TLS listener and PEM paths automatically, publishes `DNS_TLS_PORT` (default 853), and mounts `DNS_TLS_CERT_DIR` read-only. Place the PEM files inside `./dns-tls` and protect the private key. Use both Compose files for all subsequent DoT deployments and upgrades. Recreate after enabling DoT and after certificate renewal:

```bash
docker compose --env-file .env.local -f docker-compose.yml -f docker-compose.dot.yml up -d --force-recreate dns-control
kdig @YOUR_PUBLIC_DNS_IP -p 853 +tls +tls-ca +tls-sni=YOUR_DNS_HOSTNAME +tls-hostname=YOUR_DNS_HOSTNAME example.org A
```

Open the configured TCP port (default 853) in the firewall. Use `--env-file .env.local` with every DoT Compose command so Compose can interpolate the host port and certificate directory. In OPNsense **Services → Unbound DNS → DNS over TLS**, set Server IP to the DNS host, port 853, and Verify CN to the certificate hostname. Leave Domain empty for catch-all forwarding. Avoid simultaneously configuring a duplicate catch-all Query Forwarding rule. **Important:** when a router forwards DNS on behalf of PS5 clients, DNS Control may see the router's source IP rather than each console's; ensure entitlement and source-IP handling are compatible before production rollout.

## 9. Upgrades and troubleshooting

The commands below assume DoT is enabled. For plain DNS only, omit `-f docker-compose.dot.yml`.

```bash
git pull --ff-only
docker compose --env-file .env.local -f docker-compose.yml -f docker-compose.dot.yml up -d --build
docker compose --env-file .env.local -f docker-compose.yml -f docker-compose.dot.yml logs --tail=100 dns-control
```

- **Port binding failure:** inspect `ss -lntup`; host UDP/TCP 53 must be free.
- **No node registration:** check Backend URL, HTTPS trust, central IP allowlist, `NETWORK_CONTROL_SYNC_KEY`, and node ID.
- **Unexpected empty configuration:** verify `.env.local` is passed by Compose and variables match `config.yaml`.
- **DNS timeout:** check both protocols, upstream access, and client entitlement.
- **DoT TLS failure:** check DNS hostname, certificate chain, key permissions, port 853, and SNI.
- **Multiple nodes:** each requires a unique `NODE_ID` and its own actually reachable public DNS IP.

## 10. Advanced features (not needed for DNS-only installation)

For managed SNI responses without direct Edge Agent registration, enable `WRAPLINK_BACKEND_AGENT_SNAPSHOT_ENABLED=true` only after verifying compatible Backend snapshot support and fresh agent heartbeats. Backend-authoritative agent snapshots, origin lookup delegation to Edge Agents, Full Route origin APIs, and parent DNS Control are optional integration features. Do **not** enable them as part of the minimum standalone setup. Their settings require compatible Backend/Edge Agent releases and additional security checks. See [Edge Agent setup](https://github.com/Wraplink/edge-agent/blob/main/docs/new-agent-setup.md) and [platform environment reference](https://github.com/Wraplink/platform/blob/main/docs/environment-variables.md).

## Optional shared allocation mode

For a coordinated shared-mode deployment, set `WRAPLINK_SHARED_ALLOCATIONS_ENABLED=true` and `WRAPLINK_BACKEND_AGENT_SNAPSHOT_ENABLED=true` in `.env.local`. Backend synchronization and node registration must be enabled. Keep the matching control key and existing registration credentials. Recreate the container with its normal Compose overlays. The controller fetches allocation snapshots every 5 seconds and caps local lease validity at 15 seconds from snapshot generation. It does not allocate independently in shared mode. Keep the flag false until staging validation. See [shared allocation contract](shared-allocation-contract.md).

## Gaming edge DNS pool

Set the following in the DNS Control environment (replace the example origins and token):

```dotenv
DNS_GAMING_EDGE_URLS=https://edge1.example.com:9092,https://edge2.example.com:9092
DNS_ORIGIN_AGENT_TOKEN=<shared-origin-dns-token>
```

Each origin must expose the authenticated POST /api/v1/dns/resolve endpoint over HTTPS and use the same origin DNS token (at least 32 characters). Only configure trusted, administrator-controlled origins. The pool overrides the YAML gaming_edge_urls list when the environment variable is nonempty. Gaming edge lookups do not fall back to local recursive DNS when the pool fails. The DNS response address pool is separately selected from healthy SNI agents; this setting does not enable UDP forwarding.

### Native Edge Agent HTTPS deployment

After Edge Agent PR #74 is merged and deployed, use native `origin_dns.tls.enabled: true`, certificate and key paths, and `origin_dns.allowed_ips` with the actual DNS Control egress addresses. Mount the certificate directory read-only using the Edge Agent `docker-compose.tls.yml` overlay. Configure trusted hostname certificates and restrict TCP/9092 at the edge firewall. No Nginx is needed on standalone DNS Control or native TLS edge nodes. Existing central Platform Nginx is unchanged. See the [Edge Agent setup guide](https://github.com/Wraplink/edge-agent/blob/main/docs/new-agent-setup.md). Never send the shared token over public plaintext HTTP.

## General origin resolver pool (Developer mode)

`DNS_ORIGIN_AGENT_URL` accepts a single origin or a comma-separated list of HTTPS origins, for example:

```dotenv
DNS_ORIGIN_AGENT_URL=https://edge1.example.com:9092,https://edge2.example.com:9092
DNS_GAMING_EDGE_URLS=https://edge1.example.com:9092,https://edge2.example.com:9092
```

Both pools use round-robin selection, failover on transport errors, SERVFAIL and REFUSED, a five-second total resolution budget and a ten-second endpoint cooldown. NXDOMAIN is returned without retry. Each configured pool has independent health state; Gaming uses the general pool if its own list is empty. A configured pool does not fall back to local DNS. Developer keeps existing managed-domain policies and returns unmodified origin answers for ordinary queries; Gaming uses dynamic SNI for unmatched names only under Hijack All. Global blocking and explicit Full Route policies remain unchanged. Multiple endpoints require HTTPS and a shared origin token of at least 32 characters. Legacy single private HTTP origins remain supported.

See [Gaming strategy](gaming-strategy.md) before changing the resolver pool or rolling out mixed versions.
