#!/usr/bin/env bash
# One-command UAT installer for the isolated Snell Edition.
# The native xboard-node binary, CLI, service, config and state are never touched.
set -euo pipefail
umask 077
readonly repo="vcdog/Xboard-Node"
readonly release_tag="m6.9-uat-r2.5.3"
readonly unit="xboard-node-snell.service"
readonly cli="/usr/local/bin/xbctl-snell"
fail(){ echo "ERROR: $*" >&2; exit 1; }
usage(){
  cat <<'HELP'
Usage:
  curl -fsSL https://raw.githubusercontent.com/vcdog/Xboard-Node/m6.9-uat-r2.5.3/deploy/snell/install-snell.sh | sudo bash -s -- \
    --panel https://xboard.example.com --token <SCOPE_TOKEN> --scope-id 12 --machine-id 7
Required: --panel, --token, --scope-id, --machine-id
Optional: --ca-file <private CA file>
Installs and starts only xboard-node-snell.service.
HELP
}
panel=""; token=""; scope_id=""; machine_id=""; ca_input=""
while (($#)); do
  case "$1" in
    --panel) (($# >= 2)) || usage; panel=$2; shift 2 ;;
    --token) (($# >= 2)) || usage; token=$2; shift 2 ;;
    --scope-id) (($# >= 2)) || usage; scope_id=$2; shift 2 ;;
    --machine-id) (($# >= 2)) || usage; machine_id=$2; shift 2 ;;
    --ca-file) (($# >= 2)) || usage; ca_input=$2; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage; fail "unknown argument: $1" ;;
  esac
done
[[ $EUID == 0 ]] || fail "run with sudo/root"
[[ -n "$panel" && -n "$token" && -n "$scope_id" && -n "$machine_id" ]] || usage
[[ "$token" =~ ^[a-f0-9]{64}$ ]] || fail "invalid scope token"
[[ "$scope_id" =~ ^[1-9][0-9]{0,17}$ && "$machine_id" =~ ^[1-9][0-9]{0,17}$ ]] || fail "invalid scope or Machine ID"
command -v systemctl >/dev/null || fail "systemd is required"
command -v curl >/dev/null || fail "curl is required"
command -v unzip >/dev/null || fail "unzip is required"
command -v python3 >/dev/null || fail "python3 is required"
command -v sha256sum >/dev/null || fail "sha256sum is required"
python3 - "$panel" <<'PY'
import sys
from urllib.parse import urlsplit
u=urlsplit(sys.argv[1])
if u.scheme != "https" or not u.hostname or u.username or u.password or u.query or u.fragment or u.path not in ("", "/"):
    raise SystemExit("panel must be an HTTPS origin without credentials, path, query or fragment")
PY
case "$(uname -m)" in
  x86_64|amd64) arch="linux-amd64" ;;
  aarch64|arm64) arch="linux-arm64" ;;
  *) fail "unsupported architecture: $(uname -m)" ;;
esac
asset="xboard-node-snell-${arch}.zip"
tmp=$(mktemp -d /tmp/xboard-node-snell-install.XXXXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
bundle="$tmp/bundle"
mkdir -m 0700 "$bundle"

# CI-only local fixture. Production always downloads the immutable prerelease.
if [[ "${GITHUB_ACTIONS:-}" == "true" && "${XSE_INSTALL_CI:-}" == "1" ]]; then
  [[ -n "${XSE_RELEASE_BUNDLE:-}" && -d "$XSE_RELEASE_BUNDLE" && ! -L "$XSE_RELEASE_BUNDLE" ]] ||
    fail "invalid CI fixture bundle"
  cp -a -- "$XSE_RELEASE_BUNDLE/." "$bundle/"
else
  [[ -z "${XSE_RELEASE_BUNDLE:-}" ]] || fail "local bundle override is CI-only"
  metadata="$tmp/release.json"
  curl -fsSL --proto '=https' --tlsv1.2 \
    -H 'Accept: application/vnd.github+json' \
    -H 'X-GitHub-Api-Version: 2022-11-28' \
    "https://api.github.com/repos/${repo}/releases/tags/${release_tag}" -o "$metadata"
  python3 - "$metadata" "$asset" "$release_tag" > "$tmp/asset.info" <<'PY'
import json,re,sys
path,name,tag=sys.argv[1:]
d=json.load(open(path,encoding="utf-8"))
if d.get("draft") or not d.get("prerelease") or d.get("tag_name") != tag:
    raise SystemExit("pinned UAT prerelease is missing or not marked prerelease")
items=[x for x in d.get("assets",[]) if x.get("name")==name and x.get("state")=="uploaded"]
if len(items)!=1:
    raise SystemExit("pinned architecture asset is missing or duplicated")
a=items[0]
digest=a.get("digest") or ""
url=a.get("browser_download_url") or ""
prefix=f"https://github.com/vcdog/Xboard-Node/releases/download/{tag}/"
if not re.fullmatch(r"sha256:[0-9a-f]{64}",digest) or not url.startswith(prefix):
    raise SystemExit("release asset has no trusted SHA256 or URL")
print(url)
print(digest.split(":",1)[1])
PY
  mapfile -t asset_info < "$tmp/asset.info"
  [[ ${#asset_info[@]} == 2 ]] || fail "invalid release asset metadata"
  archive="$tmp/$asset"
  curl -fsSL --proto '=https' --tlsv1.2 --retry 3 "${asset_info[0]}" -o "$archive"
  actual=$(sha256sum -- "$archive"); actual=${actual%% *}
  [[ "$actual" == "${asset_info[1]}" ]] || fail "release archive SHA256 mismatch"
  python3 - "$archive" <<'PY'
import pathlib,stat,sys,zipfile
expected={"xboard-node-snell","install.sh","xbctl-snell","xboard-node-snell.service","snell-m6-executable.md","SHA256SUMS.txt"}
with zipfile.ZipFile(sys.argv[1]) as z:
    infos=z.infolist()
    names=[x.filename for x in infos]
    if set(names)!=expected or len(names)!=len(expected):
        raise SystemExit("unexpected or incomplete release archive contents")
    for x in infos:
        p=pathlib.PurePosixPath(x.filename)
        mode=x.external_attr >> 16
        if p.is_absolute() or len(p.parts)!=1 or ".." in p.parts or stat.S_ISLNK(mode):
            raise SystemExit("unsafe release archive entry")
PY
  unzip -q "$archive" -d "$bundle"
fi

for name in xboard-node-snell install.sh xbctl-snell xboard-node-snell.service snell-m6-executable.md SHA256SUMS.txt; do
  [[ -f "$bundle/$name" && ! -L "$bundle/$name" ]] || fail "incomplete bundle: $name"
done
(cd "$bundle" && sha256sum -c SHA256SUMS.txt)
node_sha=$(awk '$2=="xboard-node-snell"{print $1}' "$bundle/SHA256SUMS.txt")
cli_sha=$(awk '$2=="xbctl-snell"{print $1}' "$bundle/SHA256SUMS.txt")
[[ "$node_sha" =~ ^[a-f0-9]{64}$ && "$cli_sha" =~ ^[a-f0-9]{64}$ ]] || fail "invalid inner binary checksums"

# The local installer owns all edition filesystem changes and leaves the
# service stopped/disabled. Official xboard-node paths are not modified.
bash "$bundle/install.sh" install "$bundle/xboard-node-snell" "$node_sha" machine "$cli_sha"
token_file="$tmp/scope-token"
printf '%s\n' "$token" > "$token_file"
chmod 0600 "$token_file"
unset token
bind_args=(bind-machine --panel-url "$panel" --scope-id "$scope_id" --machine-id "$machine_id" --token-file "$token_file")
if [[ -n "$ca_input" ]]; then
  [[ -f "$ca_input" && ! -L "$ca_input" ]] || fail "invalid CA file"
  ca_file="$tmp/panel-ca.pem"
  install -m 0600 -o root -g root -- "$ca_input" "$ca_file"
  bind_args+=(--ca-file "$ca_file")
fi
"$cli" "${bind_args[@]}"
"$cli" config check
"$cli" service enable
if ! "$cli" service start; then
  "$cli" service disable >/dev/null 2>&1 || true
  fail "Snell service did not start; configuration and accounting state were retained"
fi
systemctl is-active --quiet "$unit" || fail "Snell systemd service is not active"
echo "Snell Machine installed and started: machine_id=${machine_id}, scope_id=${scope_id}"
echo "Manage with: xbctl-snell status | list | health | service logs"
