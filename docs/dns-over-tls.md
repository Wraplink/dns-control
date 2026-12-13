# DNS over TLS (DoT) and Cloudflare DNS-01

This guide applies to standalone dns-control deployments using the repository's Docker Compose files. DoT terminates TLS natively in dns-control; no Nginx is required. Existing UDP/TCP DNS on port 53 remains available.

## 0. Prepare the host: release DNS port 53 (Debian 13)

For both plain DNS and DoT deployments, Docker must be able to publish TCP and UDP port 53. If deployment fails with `failed to bind host port 0.0.0.0:53/tcp: address already in use`, inspect the owner:

```sh
sudo ss -lntup '( sport = :53 )'
```

If systemd-resolved owns 127.0.0.53:53 or 127.0.0.54:53, disable only its stub listener. Keep systemd-resolved running. If another service owns the port, investigate that service instead; do not blindly stop it. On an existing DNS node, schedule a maintenance window and ensure alternative DNS is available.

First confirm that systemd-resolved has reachable upstream DNS servers independent of dns-control:

```sh
resolvectl status
cat /run/systemd/resolve/resolv.conf
```

Do not proceed if there are no usable upstream resolvers. If another network manager owns /etc/resolv.conf, coordinate the change with that manager. As root, back up the original resolver configuration (including symlink identity) and create a dedicated drop-in. Do not overwrite an existing backup or drop-in; inspect them first.

```sh
sudo cp -an /etc/resolv.conf /etc/resolv.conf.wraplink.bak
sudo mkdir -p /etc/systemd/resolved.conf.d
sudoedit /etc/systemd/resolved.conf.d/99-wraplink.conf
```

Set the drop-in contents:

```ini
[Resolve]
DNSStubListener=no
```

Switch host DNS to the upstream resolver file before restarting the service:

```sh
sudo ln -sfn /run/systemd/resolve/resolv.conf /etc/resolv.conf
sudo systemctl restart systemd-resolved
getent hosts github.com
sudo ss -lntup '( sport = :53 )'
```

Verify host DNS resolution works and port 53 is free before first deployment. Port 5355 (LLMNR) is unrelated. No Docker restart or reboot is needed. The upstream resolver file bypasses the local stub and may not preserve per-link split DNS behavior; review this on hosts using VPN or split DNS.

Deploy from the repository root using `sudo bash scripts/deploy.sh` (configure TLS first if required). Verify both transports:

```sh
sudo ss -lntup '( sport = :53 or sport = :853 )'
dig @127.0.0.1 example.com A
dig @127.0.0.1 example.com A +tcp
```

Expect a response consistent with client authorization and DNS policy. TCP 853 is optional.

**Rollback:** If host resolution fails, or the host no longer needs to publish DNS port 53, stop dns-control first (this interrupts client DNS), then restore the original resolver configuration. Only remove the drop-in created above.

```sh
docker stop dns-control
sudo rm /etc/systemd/resolved.conf.d/99-wraplink.conf
sudo cp -a --remove-destination /etc/resolv.conf.wraplink.bak /etc/resolv.conf
sudo systemctl restart systemd-resolved
getent hosts github.com
```

These are explicit host administration steps; the deployment script does not modify system DNS automatically.

## 1. DNS and firewall

Create an A record for your DNS hostname (for example, dns-api.wraplink.ir) pointing to the DNS node's public IPv4 address. Add AAAA only if IPv6 is reachable. Set Cloudflare proxy status to **DNS only** (grey cloud): ordinary Cloudflare HTTP proxying does not forward DoT on TCP 853. Allow inbound TCP 853 and retain UDP/TCP 53 as required. For multiple nodes, install a valid certificate for the client-facing hostname on every node.

## 2. Issue a publicly trusted certificate

On Debian, install Certbot and its Cloudflare plugin:

```sh
sudo apt update
sudo apt install certbot python3-certbot-dns-cloudflare
sudo install -d -m 700 /etc/letsencrypt/secrets
sudo install -m 600 /dev/null /etc/letsencrypt/secrets/cloudflare.ini
sudoedit /etc/letsencrypt/secrets/cloudflare.ini
```

Create a scoped Cloudflare API token with Zone:DNS:Edit for the relevant zone (and Zone:Zone:Read if needed for zone discovery). Put the token in the credentials file:

```ini
dns_cloudflare_api_token = REPLACE_WITH_TOKEN
```

Never commit this file or expose the token in logs. Issue the certificate, replacing the example hostname and email:

```sh
sudo certbot certonly --dns-cloudflare \
  --dns-cloudflare-credentials /etc/letsencrypt/secrets/cloudflare.ini \
  --dns-cloudflare-propagation-seconds 60 \
  --cert-name dns-api.wraplink.ir \
  -d dns-api.wraplink.ir \
  --agree-tos -m admin@example.com --non-interactive
```

Cloudflare DNS-01 validates domain ownership without opening port 80. Do not use a Cloudflare Origin CA certificate for public DoT clients: it is not generally trusted by their system trust stores. Cloudflare's Full (strict) HTTP SSL mode is separate from native DoT.

## 3. Configure and deploy

From the dns-control checkout (example: /opt/wraplink/dns-control), preserve your existing .env.local settings and add or update:

```dotenv
DNS_TLS_PORT=853
DNS_TLS_CERT_DIR=/etc/wraplink/dns-tls
```

Copy the certificate and key into the dedicated directory. Copy actual files rather than mounting Certbot's live symlinks, whose targets may not exist inside the container.

```sh
sudo install -d -o root -g 10001 -m 750 /etc/wraplink/dns-tls
sudo install -m 644 /etc/letsencrypt/live/dns-api.wraplink.ir/fullchain.pem /etc/wraplink/dns-tls/fullchain.pem
sudo install -o root -g 10001 -m 640 /etc/letsencrypt/live/dns-api.wraplink.ir/privkey.pem /etc/wraplink/dns-tls/privkey.pem
```

The image runs as UID/GID 10001:10001. The directory and key permissions above grant that group access without making the key world-readable. Run deployment with sufficient host permissions to read the files (for example, sudo).

```sh
sudo bash scripts/deploy.sh
docker logs --tail 100 dns-control
```

The overlay sets DNS_TLS_LISTEN=:853, DNS_TLS_CERT_FILE=/run/dns-tls/fullchain.pem and DNS_TLS_KEY_FILE=/run/dns-tls/privkey.pem automatically. The certificate directory is mounted read-only. Use the same deploy script for subsequent upgrades. It automatically includes the overlay when DNS_TLS_CERT_DIR is set, validates certificate files, and refuses to silently remove an existing TLS listener. For plain DNS on a new node, leave DNS_TLS_CERT_DIR empty.

## 4. Verify from an external network

```sh
openssl s_client -connect dns-api.wraplink.ir:853 \
  -servername dns-api.wraplink.ir \
  -verify_hostname dns-api.wraplink.ir -verify_return_error </dev/null

kdig @dns-api.wraplink.ir -p 853 +tls +tls-ca \
  +tls-hostname=dns-api.wraplink.ir example.com A
```

Expect successful certificate verification and a DNS response consistent with the client's authorization and policy. Test each node IP separately using the same TLS hostname. Also verify existing UDP/TCP DNS on port 53.

## 5. Automatic renewal

Create /etc/letsencrypt/renewal-hooks/deploy/50-wraplink-dns-control (adjust the checkout path if necessary):

```sh
#!/bin/sh
set -eu
[ "$RENEWED_LINEAGE" = /etc/letsencrypt/live/dns-api.wraplink.ir ] || exit 0
install -m 644 "$RENEWED_LINEAGE/fullchain.pem" /etc/wraplink/dns-tls/fullchain.pem
install -o root -g 10001 -m 640 "$RENEWED_LINEAGE/privkey.pem" /etc/wraplink/dns-tls/privkey.pem
cd /opt/wraplink/dns-control
docker compose --env-file .env.local -f docker-compose.yml -f docker-compose.dot.yml restart dns-control
```

If using a non-root container, preserve the required key ownership/group in the hook. Restarting ensures the new certificate is loaded and briefly interrupts DNS; stagger renewals/restarts across redundant nodes.

```sh
sudo chmod 750 /etc/letsencrypt/renewal-hooks/deploy/50-wraplink-dns-control
sudo systemctl enable --now certbot.timer
sudo certbot renew --dry-run
systemctl list-timers certbot.timer
```

A dry run checks renewal but does not normally execute deploy hooks. Test the hook separately during a maintenance window with RENEWED_LINEAGE set to the live certificate directory, then repeat external TLS verification.

## 6. Troubleshooting

- Timeout: check DNS-only status, firewall, public IP, and TCP 853 listener (ss -lntp).
- Certificate verification failure: check hostname, expiry, full chain and system trust store.
- Container startup failure: check certificate paths, permissions and the Compose overlay.
- TLS succeeds but DNS fails: check dns-control logs, client entitlement, upstream DNS and domain policy.
- Origin agent TLS (DNS_ORIGIN_AGENT_URL / DNS_GAMING_EDGE_URLS) is a separate outbound connection; do not disable certificate verification to fix it.

References: [Certbot Cloudflare plugin](https://certbot-dns-cloudflare.readthedocs.io/en/stable/), [Cloudflare proxy status](https://developers.cloudflare.com/dns/proxy-status/).
