#!/usr/bin/env bash
# Run the same wire matrix against Edge Agent without a production module dependency.
set -euo pipefail
cd "$(dirname "$0")/.."
edge=${1:-../edge-agent}
fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT
cp -R go.mod go.sum internal "$fixture/"
mkdir "$fixture/internal/origindns"
cp "$edge/internal/origindns/handler.go" "$fixture/internal/origindns/"
cp scripts/integration/edge_origin.go.txt "$fixture/internal/dns/wire_origin_test.go"
cd "$fixture"
go test -count=1 -v -run '^TestManagedWire$' ./internal/dns
