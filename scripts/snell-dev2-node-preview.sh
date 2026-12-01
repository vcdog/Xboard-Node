#!/usr/bin/env bash
set -euo pipefail
root=$(git rev-parse --show-toplevel)
core=$(realpath "${1:?path to pinned sing-box checkout required}")
expected=47ed98379c3f11706f26bffe30a808f6ef03560a
test "$(git -C "$core" rev-parse HEAD)" = "$expected"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/core" "$tmp/node"
git -C "$core" archive HEAD | tar -x -C "$tmp/core"
git -C "$root" archive HEAD | tar -x -C "$tmp/node"
cd "$tmp/core"
bash scripts/snell-dev2-prepare-runtime.sh
cd "$tmp/node"
export GOWORK=off
go mod edit -replace="github.com/sagernet/sing-box=$tmp/core"
go mod edit -replace="github.com/sagernet/sing=$tmp/core/.snell-compat/sing"
go mod edit -replace="github.com/sagernet/sing-snell=$tmp/core/.snell-compat/sing-snell"
go test -mod=mod -tags=xboard_snell_preview -race -count=1 -timeout=120s -v -run '^TestSnellPreview' ./internal/kernel/singbox
go test -mod=mod -tags=xboard_snell_preview -count=1 ./internal/snell ./internal/kernel/singbox
