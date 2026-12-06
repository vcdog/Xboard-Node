#!/usr/bin/env bash
set -euo pipefail
root=$(git rev-parse --show-toplevel)
core=$(realpath "${1:?path to pinned sing-box checkout required}")
expected=2195fa289c26ed3c6fd2fe9a6a7a600aeca3b9c0
test "$(git -C "$core" rev-parse HEAD)" = "$expected"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/core" "$tmp/node"
git -C "$core" archive HEAD | tar -x -C "$tmp/core"
git -C "$root" archive HEAD | tar -x -C "$tmp/node"
cd "$tmp/core"
bash scripts/snell-dev2-prepare-psk.sh
# R5 CI-only client fixture correction. Server uses the original library
# except for the client's TLS-record offset correction; exact source checked.
if [[ "${XSE_R5_SHADOWTLS_CI:-0}" == "1" ]]; then
  test "${GITHUB_ACTIONS:-}" = true
  source=$(go mod download -json github.com/sagernet/sing-shadowtls@v0.2.1-0.20250503051639-fcd445d33c11 | python3 -c 'import json,sys; d=json.load(sys.stdin); assert not d.get("Error"),d.get("Error"); print(d["Dir"])')
  python3 "$root/scripts/prepare-r5-shadowtls.py" "$source"
fi
cd "$tmp/node"
export GOWORK=off
go mod edit -replace="github.com/sagernet/sing-box=$tmp/core"
go mod edit -replace="github.com/sagernet/sing=$tmp/core/.snell-compat/sing"
go mod edit -replace="github.com/sagernet/sing-snell=$tmp/core/.snell-compat/sing-snell"
if [[ "${XSE_R5_SHADOWTLS_CI:-0}" == "1" ]]; then
  go mod edit -replace="github.com/sagernet/sing-shadowtls=$tmp/core/.snell-compat/sing-shadowtls"
fi
if [[ "${XSE_HTTP_CI:-0}" == "1" && -n "${XSE_HTTP_FIXTURE:-}" ]]; then
  if [[ "${XSE_PRODUCT_HTTP_CI:-0}" == "1" ]]; then
    go build -mod=mod -tags=xboard_snell_preview -trimpath -ldflags "-X main.buildRevision=$(git -C "$root" rev-parse HEAD)" -o "$tmp/xboard-node-snell" ./cmd/xboard-node-snell
    CGO_ENABLED=0 go build -mod=mod -tags=xboard_snell_preview -trimpath -ldflags "-X main.buildRevision=$(git -C "$root" rev-parse HEAD)" -o "$tmp/xbctl-snell" ./cmd/xbctl-snell
    selector='^TestM6RealLaravel(ManagedNode|MachineSupervisor16Nodes|MachineRecoveryReplay)$'
    if [[ "${XSE_R5_MACHINE_CI:-0}" == "1" ]]; then
      selector='^TestR5RealLaravelMachineTransport$'
      go test -mod=mod -tags=xboard_snell_preview -race -count=1 -v -run '^(TestManagedShadowTLSContract|TestShadowTLSMetricsValidation)$' ./internal/snell
    fi
    XSE_M6_TEST_BINARY="$tmp/xboard-node-snell" XSE_M6_CLI_BINARY="$tmp/xbctl-snell" go test -mod=mod -tags=xboard_snell_preview -race -count=1 -timeout=300s -v -run "$selector" ./cmd/xboard-node-snell
    exit
  fi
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

go test -mod=mod -tags=xboard_snell_preview -race -count=1 -v ./internal/snellconfig ./internal/snellctl

# Independent M6 executable is an additional build, not a replacement for
# the original node binary. Only available with explicit preview tag.
go build -mod=mod -tags=xboard_snell_preview -trimpath -ldflags "-X main.buildRevision=$(git -C "$root" rev-parse HEAD)" -o "$tmp/xboard-node-snell" ./cmd/xboard-node-snell
"$tmp/xboard-node-snell" version
CGO_ENABLED=0 go build -mod=mod -tags=xboard_snell_preview -trimpath -ldflags "-X main.buildRevision=$(git -C "$root" rev-parse HEAD)" -o "$tmp/xbctl-snell" ./cmd/xbctl-snell
"$tmp/xbctl-snell" --help
XSE_M6_TEST_BINARY="$tmp/xboard-node-snell" go test -mod=mod -tags=xboard_snell_preview -race -count=1 -timeout=90s -v ./cmd/xboard-node-snell

if [[ -n "${XSE_M6_PACKAGE_DIR:-}" ]]; then
  test "${GITHUB_ACTIONS:-}" = true
  mkdir -m 700 "$XSE_M6_PACKAGE_DIR"
  install -m 0755 "$tmp/xboard-node-snell" "$XSE_M6_PACKAGE_DIR/xboard-node-snell"
  install -m 0755 deploy/snell/install.sh "$tmp/xbctl-snell" "$XSE_M6_PACKAGE_DIR/"
  install -m 0644 deploy/snell/xboard-node-snell.service docs/snell-m6-executable.md "$XSE_M6_PACKAGE_DIR/"
  (cd "$XSE_M6_PACKAGE_DIR" && sha256sum xboard-node-snell install.sh xbctl-snell xboard-node-snell.service snell-m6-executable.md > SHA256SUMS.txt)
  for script in deploy/snell/install.sh deploy/snell/install-snell.sh deploy/snell/test-install.sh; do bash -n "$script"; done
  # Build the exact previous Shell-edition Node from source, with the
  # same frozen core. Test a real installed legacy unit before fresh install.
  legacy_revision=46150cffcf018c2072a72aef792dd54f3a375b4c
  mkdir "$tmp/legacy"
  git -C "$root" archive "$legacy_revision" | tar -x -C "$tmp/legacy"
  (
    cd "$tmp/legacy"
    go mod edit -replace="github.com/sagernet/sing-box=$tmp/core"
    go mod edit -replace="github.com/sagernet/sing=$tmp/core/.snell-compat/sing"
    go mod edit -replace="github.com/sagernet/sing-snell=$tmp/core/.snell-compat/sing-snell"
    go build -mod=mod -tags=xboard_snell_preview -trimpath -ldflags "-X main.buildRevision=$legacy_revision" -o deploy/snell/xboard-node-snell ./cmd/xboard-node-snell
  )
  sudo env GITHUB_ACTIONS=true XSE_INSTALL_CI=1 bash deploy/snell/test-migrate-legacy.sh "$XSE_M6_PACKAGE_DIR" "$tmp/legacy/deploy/snell"
  sudo env GITHUB_ACTIONS=true XSE_INSTALL_CI=1 bash deploy/snell/test-install.sh "$XSE_M6_PACKAGE_DIR"
fi

if [[ -n "${XSE_M6_ARM64_PACKAGE_DIR:-}" ]]; then
  test "${GITHUB_ACTIONS:-}" = true
  mkdir -m 700 "$XSE_M6_ARM64_PACKAGE_DIR"
  for name in xboard-node-snell xbctl-snell; do
    CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -mod=mod -tags=xboard_snell_preview -trimpath -ldflags "-X main.buildRevision=$(git -C "$root" rev-parse HEAD)" -o "$XSE_M6_ARM64_PACKAGE_DIR/$name" "./cmd/$name"
    readelf -h "$XSE_M6_ARM64_PACKAGE_DIR/$name" | grep -Eq 'Machine:.*AArch64'
  done
  install -m 0755 deploy/snell/install.sh "$XSE_M6_ARM64_PACKAGE_DIR/"
  install -m 0644 deploy/snell/xboard-node-snell.service docs/snell-m6-executable.md "$XSE_M6_ARM64_PACKAGE_DIR/"
  (cd "$XSE_M6_ARM64_PACKAGE_DIR" && sha256sum xboard-node-snell install.sh xbctl-snell xboard-node-snell.service snell-m6-executable.md > SHA256SUMS.txt)
fi
