#!/usr/bin/env bash
set -euo pipefail
root=$(git rev-parse --show-toplevel)
core=$(realpath "${1:?path to pinned sing-box checkout required}")
expected=7c011db9784758099c8ad24f2d728a2b11fc7088
test "$(git -C "$core" rev-parse HEAD)" = "$expected"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/core" "$tmp/node"
git -C "$core" archive HEAD | tar -x -C "$tmp/core"
git -C "$root" archive HEAD | tar -x -C "$tmp/node"
cd "$tmp/core"
bash scripts/snell-dev2-prepare-psk.sh
cd "$tmp/node"
export GOWORK=off
go mod edit -replace="github.com/sagernet/sing-box=$tmp/core"
go mod edit -replace="github.com/sagernet/sing=$tmp/core/.snell-compat/sing"
go mod edit -replace="github.com/sagernet/sing-snell=$tmp/core/.snell-compat/sing-snell"
if [[ "${XSE_HTTP_CI:-0}" == "1" && -n "${XSE_HTTP_FIXTURE:-}" ]]; then
  selector='^TestSnellPreviewM53LaravelHTTPUAT$'
  if [[ "${XSE_QUOTA_HTTP_CI:-0}" == "1" ]]; then
    selector='^TestSnellPreviewM53LaravelQuotaUAT$'
  elif [[ "${XSE_WATCH_HTTP_CI:-0}" == "1" ]]; then
    selector='^TestSnellPreviewM53LaravelWatchUAT$'
  elif [[ "${XSE_COMPAT_HTTP_CI:-0}" == "1" ]]; then
    selector='^TestSnellPreviewM53LaravelMixedWireUAT$'
  fi
  go test -mod=mod -tags=xboard_snell_preview -race -count=1 -timeout=120s -v -run "$selector" ./internal/kernel/singbox
  exit
fi
go test -mod=mod -tags=xboard_snell_preview -race -count=1 -timeout=120s -v -run '^TestSnellPreview' ./internal/kernel/singbox
go test -mod=mod -tags=xboard_snell_preview -count=1 ./internal/snell ./internal/kernel/singbox
