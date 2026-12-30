#!/usr/bin/env bash
# One-command UAT installer for the isolated Snell Edition.
# The native xboard-node binary, CLI, service, config and state are never touched.
set -euo pipefail
umask 077
readonly repo="vcdog/Xboard-Node"
readonly legacy_release_tag="m6.9-uat-r2.5.3"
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
For a separately approved normal-network candidate:
  --candidate-tag m6.9-uat-r5-<version> --expected-node <40hex> --expected-core <40hex> --network-listen-ip <IPv4>
All four candidate parameters are required together; legacy releases remain loopback-only.
Optional normal-network TLS backend: --shadowtls-handshake-port <443 remote or 1024-65535 local> --shadowtls-sni <certificate DNS name>
Installs and starts only xboard-node-snell.service.
HELP
}
panel=""; token=""; scope_id=""; machine_id=""; ca_input=""
candidate_tag=""; expected_node=""; expected_core=""; network_ip=""; shadow_port=""; shadow_sni=""
while (($#)); do
  case "$1" in
    --panel) (($# >= 2)) || usage; panel=$2; shift 2 ;;
    --token) (($# >= 2)) || usage; token=$2; shift 2 ;;
    --scope-id) (($# >= 2)) || usage; scope_id=$2; shift 2 ;;
    --machine-id) (($# >= 2)) || usage; machine_id=$2; shift 2 ;;
    --ca-file) (($# >= 2)) || usage; ca_input=$2; shift 2 ;;
    --candidate-tag) (($# >= 2)) || usage; candidate_tag=$2; shift 2 ;;
    --expected-node) (($# >= 2)) || usage; expected_node=$2; shift 2 ;;
    --expected-core) (($# >= 2)) || usage; expected_core=$2; shift 2 ;;
    --network-listen-ip) (($# >= 2)) || usage; network_ip=$2; shift 2 ;;
    --shadowtls-handshake-port) (($# >= 2)) || usage; shadow_port=$2; shift 2 ;;
    --shadowtls-sni) (($# >= 2)) || usage; shadow_sni=$2; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage; fail "unknown argument: $1" ;;
  esac
done
[[ $EUID == 0 ]] || fail "run with sudo/root"
[[ -n "$panel" && -n "$token" && -n "$scope_id" && -n "$machine_id" ]] || usage
[[ "$token" =~ ^[a-f0-9]{64}$ ]] || fail "invalid scope token"
[[ "$scope_id" =~ ^[1-9][0-9]{0,17}$ && "$machine_id" =~ ^[1-9][0-9]{0,17}$ ]] || fail "invalid scope or Machine ID"
if [[ -n "$candidate_tag$expected_node$expected_core$network_ip$shadow_port$shadow_sni" ]]; then
  [[ "$candidate_tag" =~ ^m6\.9-uat-r5-[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ && "$expected_node" =~ ^[a-f0-9]{40}$ && "$expected_core" =~ ^[a-f0-9]{40}$ && -n "$network_ip" ]] ||
    fail "normal-network candidate requires exact release, node/core revisions and listener"
  readonly release_tag="$candidate_tag"
else
  readonly release_tag="$legacy_release_tag"
fi
command -v systemctl >/dev/null || fail "systemd is required"
command -v curl >/dev/null || fail "curl is required"
command -v unzip >/dev/null || fail "unzip is required"
command -v python3 >/dev/null || fail "python3 is required"
command -v sha256sum >/dev/null || fail "sha256sum is required"
python3 - "$panel" "$network_ip" "$shadow_port" "$shadow_sni" <<'PY'
import ipaddress,re,sys
from urllib.parse import urlsplit
u=urlsplit(sys.argv[1])
if u.scheme != "https" or not u.hostname or u.username or u.password or u.query or u.fragment or u.path not in ("", "/"):
    raise SystemExit("panel must be an HTTPS origin without credentials, path, query or fragment")
if sys.argv[2]:
    try: ip=ipaddress.IPv4Address(sys.argv[2])
    except ValueError: raise SystemExit("network listener must be an explicit IPv4 address")
    if str(ip)!=sys.argv[2] or (not ip.is_unspecified and (ip.is_loopback or ip.is_link_local or ip.is_multicast or int(ip)==0xffffffff or int(ip)>>24==0 or int(ip)>>28==15)):
        raise SystemExit("invalid normal-network listener")
if sys.argv[3] or sys.argv[4]:
    port,sni=sys.argv[3:5]
    valid_port = port == "443" or (re.fullmatch(r"[1-9][0-9]{3,4}",port) and 1024<=int(port)<=65535)
    if not sys.argv[2] or not valid_port or len(sni)>253 or not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",sni) or re.fullmatch(r"[0-9.]+",sni):
        raise SystemExit("invalid operator-owned TLS backend")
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
  python3 - "$archive" "$candidate_tag" <<'PY'
import pathlib,stat,sys,zipfile
expected={"xboard-node-snell","install.sh","xbctl-snell","xboard-node-snell.service","snell-m6-executable.md","SHA256SUMS.txt"}
if sys.argv[2]: expected.add("candidate-provenance.json")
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
if [[ -n "$candidate_tag" ]]; then
  [[ -f "$bundle/candidate-provenance.json" && ! -L "$bundle/candidate-provenance.json" ]] || fail "candidate provenance missing"
  # Reject path traversal, duplicates, unlisted inputs and extra entries in the
  # inner manifest before running any archive executable as root.
  python3 - "$bundle" "$expected_node" "$expected_core" "$arch" <<'PY'
import json,pathlib,re,sys
p=pathlib.Path(sys.argv[1])
required={"xboard-node-snell","install.sh","xbctl-snell","xboard-node-snell.service","snell-m6-executable.md","candidate-provenance.json"}
actual=[]
for line in (p/"SHA256SUMS.txt").read_text().splitlines():
    m=re.fullmatch(r"[0-9a-f]{64}  ([A-Za-z0-9_.-]+)",line)
    if not m: raise SystemExit("invalid candidate checksum manifest")
    actual.append(m[1])
if len(actual)!=len(required) or set(actual)!=required: raise SystemExit("incomplete or duplicate candidate checksum manifest")
d=json.loads((p/"candidate-provenance.json").read_text())
if d.get("node")!=sys.argv[2] or d.get("core")!=sys.argv[3] or d.get("architecture")!=sys.argv[4] or not re.fullmatch(r"[0-9a-f]{40}",str(d.get("panel_workflow",""))) or type(d.get("run_id")) is not int or d["run_id"]<=0:
    raise SystemExit("candidate provenance does not match approved revisions/architecture")
PY
fi
(cd "$bundle" && sha256sum -c SHA256SUMS.txt)
if [[ -n "$candidate_tag" ]]; then
  chmod u+x "$bundle/xboard-node-snell" "$bundle/xbctl-snell"
  [[ "$("$bundle/xboard-node-snell" version)" == "xboard-node-snell m6-preview $expected_node" ]] || fail "candidate node build revision mismatch"
  [[ "$("$bundle/xbctl-snell" version)" == "xbctl-snell m6-preview $expected_node" ]] || fail "candidate CLI build revision mismatch"
fi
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
if [[ -n "$network_ip" ]]; then bind_args+=(--network-listen-ip "$network_ip" --watch --devices); fi
if [[ -n "$shadow_port" ]]; then bind_args+=(--shadowtls-handshake-port "$shadow_port" --shadowtls-sni "$shadow_sni"); fi
if [[ -n "$ca_input" ]]; then
  [[ -f "$ca_input" && ! -L "$ca_input" ]] || fail "invalid CA file"
  ca_file="$tmp/panel-ca.pem"
  install -m 0600 -o root -g root -- "$ca_input" "$ca_file"
  bind_args+=(--ca-file "$ca_file")
fi
"$cli" "${bind_args[@]}"
"$cli" config check
# A normal-network Machine must negotiate its exact control contract before
# enabling the service. A stale panel leaves the binding stopped for review.
if [[ -n "$network_ip" ]]; then "$cli" list --output json >/dev/null || fail "candidate panel inventory rejected"; fi
"$cli" service enable
if ! "$cli" service start; then
  "$cli" service disable >/dev/null 2>&1 || true
  fail "Snell service did not start; configuration and accounting state were retained"
fi
systemctl is-active --quiet "$unit" || fail "Snell systemd service is not active"
echo "Snell Machine installed and started: machine_id=${machine_id}, scope_id=${scope_id}"
echo "Manage with: xbctl-snell status | list | health | service logs"
