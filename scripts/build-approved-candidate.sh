#!/usr/bin/env bash
set -euo pipefail
tag=${1:?candidate tag}
core=${2:?core checkout}
out=${3:?output directory}
[[ "$tag" =~ ^m6\.9-uat-r5-[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]]
root=$(git rev-parse --show-toplevel)
node_sha=$(git rev-parse HEAD)
core_sha=$(git -C "$core" rev-parse HEAD)
test "$core_sha" = c912a5b0f1ec67ac455d1b4e7bd766c0b18a02b8
test -z "$(git status --porcelain --untracked-files=no)"
test -z "$(git -C "$core" status --porcelain)"
mkdir -p "$out"
out=$(realpath "$out")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/core" "$tmp/node"
git -C "$core" archive HEAD | tar -x -C "$tmp/core"
git archive HEAD | tar -x -C "$tmp/node"
(cd "$tmp/core" && bash scripts/snell-dev2-prepare-psk.sh)
cd "$tmp/node"
export GOWORK=off CGO_ENABLED=0
go mod edit -replace="github.com/sagernet/sing-box=$tmp/core"
go mod edit -replace="github.com/sagernet/sing=$tmp/core/.snell-compat/sing"
go mod edit -replace="github.com/sagernet/sing-snell=$tmp/core/.snell-compat/sing-snell"
go test -mod=mod -tags=xboard_snell_preview -count=1 -timeout=180s ./internal/snell ./internal/snellctl ./cmd/xboard-node-snell
go test -mod=mod -tags=xboard_snell_preview -count=1 -timeout=180s -run 'ShadowTLS|RuntimeMetrics|ManagedNetworkListener' ./internal/kernel/singbox
for arch in amd64 arm64; do
 dest="$out/linux-$arch"
 mkdir "$dest"
 for app in xboard-node-snell xbctl-snell; do
  GOOS=linux GOARCH=$arch go build -mod=mod -tags=xboard_snell_preview -trimpath -ldflags "-s -w -X main.buildRevision=$node_sha -X main.buildCoreRevision=$core_sha -X main.buildReleaseTag=$tag" -o "$dest/$app" "./cmd/$app"
 done
 install -m 0755 deploy/snell/install.sh "$dest/"
 install -m 0644 deploy/snell/xboard-node-snell.service docs/snell-m6-executable.md "$dest/"
 python3 - "$dest" "$tag" "$node_sha" "$core_sha" "$arch" <<'PY'
import json,sys,pathlib,os
p,tag,node,core,arch=sys.argv[1:]
(pathlib.Path(p)/'candidate-provenance.json').write_text(json.dumps(dict(tag=tag,node=node,core=core,architecture='linux-'+arch,production_ready=False,arm64_runtime_verified=False,run_id=int(os.environ.get('GITHUB_RUN_ID','0')),panel_workflow=os.environ.get('GITHUB_SHA',node)),indent=2)+'\n')
PY
 (cd "$dest"; sha256sum xboard-node-snell install.sh xbctl-snell xboard-node-snell.service snell-m6-executable.md candidate-provenance.json > SHA256SUMS.txt; sha256sum -c SHA256SUMS.txt)
 if [ "$arch" = amd64 ]; then
  test "$("$dest/xboard-node-snell" version)" = "xboard-node-snell m6-preview $node_sha"
  test "$("$dest/xbctl-snell" version)" = "xbctl-snell m6-preview $node_sha"
 fi
 (cd "$dest"; zip -q "$out/xboard-node-snell-linux-$arch.zip" xboard-node-snell install.sh xbctl-snell xboard-node-snell.service snell-m6-executable.md candidate-provenance.json SHA256SUMS.txt)
done
(cd "$out"; sha256sum xboard-node-snell-linux-*.zip > SHA256SUMS.txt)
