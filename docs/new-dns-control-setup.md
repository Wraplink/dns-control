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
cat > .env.local <<'EOF'
DNS_LISTEN=:8053
DNS_UPSTREAM=1.1.1.1:53,8.8.8.8:53
API_LISTEN=127.0.0.1:8080
DNS_CONTROL_AGENT_TOKEN=REPLACE_WITH_RANDOM_SECRET
DNS_CONTROL_API_TOKEN=REPLACE_WITH_DIFFERENT_RANDOM_SECRET
WRAPLINK_BACKEND_URL=https://api.wraplink.ir
NETWORK_CONTROL_SYNC_KEY=REPLACE_WITH_BACKEND_MATCHING_SECRET
NODE_ID=dns-eu-01
NODE_REGION=eu
NODE_PUBLIC_IP=REPLACE_WITH_THIS_SERVER_PUBLIC_IP
DNS_ORIGIN_AGENT_TOKEN=
DNS_TLS_LISTEN=
DNS_TLS_CERT_FILE=
DNS_TLS_KEY_FILE=
WRAPLINK_DNS_QUERY_REPORT_ENABLED=false
EOF
chmod 600 .env.local
```

Replace all `REPLACE_...` values before starting. Generate secrets with `openssl rand -hex 32`. The control sync key **must match** the existing Backend setting; do not generate a new unrelated value. `DNS_CONTROL_AGENT_TOKEN` authenticates management agent clients; `DNS_CONTROL_API_TOKEN` is the separate Backend origin-IP API token, and must match the Backend's configured DNS Control API token if those endpoints are used.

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

For a **DNS-only deployment**, remove or comment out the `dns.origin_agent_url` and `dns.origin_agent_token` entries from the copied example. These optional settings delegate origin lookups to an Edge Agent and are **not required** for normal upstream resolution. Keep parent-DNS options disabled as well. Do not confuse client DNS lookups with optional origin lookup delegation.

## 5. Create standalone Compose

Create `compose.standalone.yml` in the repository root:

```yaml
name: wraplink-dns
services:
  dns-control:
    build: .
    restart: unless-stopped
    env_file:
      - .env.local
    volumes:
      - ./config.yaml:/etc/dns-control/config.yaml:ro
      - dnsqueryspool:/var/lib/wraplink/dns-query-spool
    ports:
      - "53:8053/udp"
      - "53:8053/tcp"
    # The management API remains inside the container.
volumes:
  dnsqueryspool:
```

**Why 8053?** The container runs DNS on `DNS_LISTEN=:8053`, and Docker publishes the host's standard DNS port 53 to container port 8053. This also aligns with the image's declared ports. The API listens on container loopback `127.0.0.1:8080`, so it is intentionally unavailable from outside the container. If remote management is needed later, configure a dedicated private/TLS-protected endpoint and appropriate listener; do not simply publish 8080.

## 6. Start and verify

```bash
docker compose -f compose.standalone.yml config --quiet
docker compose -f compose.standalone.yml up -d --build
docker compose -f compose.standalone.yml ps
docker compose -f compose.standalone.yml logs --tail=100 dns-control
dig @127.0.0.1 example.org A
dig +tcp @127.0.0.1 example.org A
```

Verify that Backend registration and heartbeat for `NODE_ID` succeed, and that the advertised public address matches the reachable host IP. Test externally using an **entitled** client. Unentitled remote queries may be refused by design. Check firewall, UDP/TCP 53 forwarding, Backend allowlist, sync key, and upstream egress if validation fails.

## 7. Optional DNS query reporting

Enable only when the central Backend supports DNS query ingestion:

```dotenv
WRAPLINK_DNS_QUERY_REPORT_ENABLED=true
WRAPLINK_DNS_QUERY_SPOOL_DIR=/var/lib/wraplink/dns-query-spool
WRAPLINK_DNS_QUERY_SPOOL_MAX_BYTES=67108864
```

Add these to `.env.local` and recreate the container. The named volume preserves queued batches; **never use `docker compose down -v`** unless deliberately deleting them. See [DNS query reporting operations](dns-query-reporting-operations.md).

## 8. Optional DNS over TLS (DoT)

For OPNsense or another DoT client, issue a trusted certificate for a DNS hostname pointing at this host. Mount certificate and private key read-only, ensuring UID 10001 in the container can read the key. Add to `.env.local`:

```dotenv
DNS_TLS_LISTEN=:853
DNS_TLS_CERT_FILE=/run/dns-tls/fullchain.pem
DNS_TLS_KEY_FILE=/run/dns-tls/privkey.pem
```

In `compose.standalone.yml`, add `"853:853/tcp"` to the existing `ports` and add a read-only certificate mount, for example `- ./dns-tls:/run/dns-tls:ro` under `volumes`. Place the PEM files inside `./dns-tls` and protect the private key. The `config.yaml` TLS fields above already reference these variables. Recreate after enabling DoT and after certificate renewal:

```bash
docker compose -f compose.standalone.yml up -d --force-recreate dns-control
kdig @YOUR_PUBLIC_DNS_IP -p 853 +tls +tls-ca +tls-sni=YOUR_DNS_HOSTNAME +tls-hostname=YOUR_DNS_HOSTNAME example.org A
```

Open TCP/853 in the firewall. In OPNsense **Services → Unbound DNS → DNS over TLS**, set Server IP to the DNS host, port 853, and Verify CN to the certificate hostname. Leave Domain empty for catch-all forwarding. Avoid simultaneously configuring a duplicate catch-all Query Forwarding rule. **Important:** when a router forwards DNS on behalf of PS5 clients, DNS Control may see the router's source IP rather than each console's; ensure entitlement and source-IP handling are compatible before production rollout.

## 9. Upgrades and troubleshooting

```bash
git pull --ff-only
docker compose -f compose.standalone.yml up -d --build
docker compose -f compose.standalone.yml logs --tail=100 dns-control
```

- **Port binding failure:** inspect `ss -lntup`; host UDP/TCP 53 must be free.
- **No node registration:** check Backend URL, HTTPS trust, central IP allowlist, `NETWORK_CONTROL_SYNC_KEY`, and node ID.
- **Unexpected empty configuration:** verify `.env.local` is passed by Compose and variables match `config.yaml`.
- **DNS timeout:** check both protocols, upstream access, and client entitlement.
- **DoT TLS failure:** check DNS hostname, certificate chain, key permissions, port 853, and SNI.
- **Multiple nodes:** each requires a unique `NODE_ID` and its own actually reachable public DNS IP.

## 10. Advanced features (not needed for DNS-only installation)

Backend-authoritative agent snapshots, origin lookup delegation to Edge Agents, Full Route origin APIs, and parent DNS Control are optional integration features. Do **not** enable them as part of the minimum standalone setup. Their settings require compatible Backend/Edge Agent releases and additional security checks. See [Edge Agent setup](https://github.com/Wraplink/edge-agent/blob/main/docs/new-agent-setup.md) and [platform environment reference](https://github.com/Wraplink/platform/blob/main/docs/environment-variables.md).

