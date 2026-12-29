#!/usr/bin/env bash
# Run only in an isolated Linux test environment with the pinned preview
# dependencies already prepared. The real wire tests use loopback fixtures.
set -euo pipefail
umask 077
test "$(uname -s)" = Linux
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -f -- "$work/node" "$work/cli"; rmdir -- "$work"' EXIT
opts=(-tags=xboard_snell_preview -mod=readonly)
if [[ -n "${XSE_PREVIEW_MODFILE:-}" ]]; then opts+=("-modfile=$XSE_PREVIEW_MODFILE"); fi
python3 scripts/ha-p0-faults.py
go build "${opts[@]}" -o "$work/node" ./cmd/xboard-node-snell
go build "${opts[@]}" -o "$work/cli" ./cmd/xbctl-snell
sha256sum "$work/node" "$work/cli"
go test -count=1 -timeout 5m "${opts[@]}" ./internal/snell ./internal/snellctl ./internal/kernel/singbox
XSE_M6_TEST_BINARY="$work/node" XSE_HA_LONG=1 go test -v -count=1 -timeout 14m "${opts[@]}" ./cmd/xboard-node-snell
