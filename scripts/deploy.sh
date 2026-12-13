#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

usage() { echo "Usage: bash scripts/deploy.sh"; }
if [[ ${1:-} == --help && $# == 1 ]]; then usage; exit 0; fi
if (( $# != 0 )); then usage >&2; exit 2; fi

for file in .env.local config.yaml; do
  if [[ ! -f "$file" || ! -r "$file" || ! -s "$file" ]]; then
    echo "Missing, empty or unreadable configuration: $file" >&2
    exit 1
  fi
done

compose=(docker compose --env-file .env.local -f docker-compose.yml)
compose_env=$("${compose[@]}" config --environment)
tls_dir=$(printf '%s\n' "$compose_env" | sed -n 's/^DNS_TLS_CERT_DIR=//p')
unset compose_env

# An explicit directory opts in. Never silently remove TLS from an existing node.
existing=$("${compose[@]}" ps -aq dns-control)
if [[ -z "$tls_dir" && -n "$existing" ]]; then
  running_env=$(docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$existing")
  if grep -q '^DNS_TLS_LISTEN=.' <<< "$running_env"; then
    echo "Existing TLS listener detected; set DNS_TLS_CERT_DIR before deploying." >&2
    exit 1
  fi
  unset running_env
fi

if [[ -n "$tls_dir" ]]; then
  for file in "$tls_dir/fullchain.pem" "$tls_dir/privkey.pem"; do
    if [[ ! -f "$file" || ! -r "$file" || ! -s "$file" ]]; then
      echo "Missing, empty or unreadable DNS TLS file: $file" >&2
      exit 1
    fi
  done
  compose+=(-f docker-compose.dot.yml)
fi

"${compose[@]}" config --quiet
"${compose[@]}" up -d --build --wait --wait-timeout 120
"${compose[@]}" ps
