#!/usr/bin/env bash
# Disposable GitHub runner only; real isolated systemd and compiled CLI.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "$EUID" == 0 && "${XSE_INSTALL_CI:-}" == 1 ]] || exit 2
bundle=$(realpath "${1:?candidate bundle required}")
binary=$bundle/xboard-node-snell
cli=$bundle/xbctl-snell
installer=$bundle/install.sh
digest=$(sha256sum -- "$binary"); digest=${digest%% *}
cli_digest=$(sha256sum -- "$cli"); cli_digest=${cli_digest%% *}
for p in /etc/xboard-node-snell /var/lib/xboard-node-snell /usr/local/bin/xboard-node-snell /usr/local/bin/xbctl-snell /usr/local/libexec/xboard-node-snell /etc/systemd/system/xboard-node-snell.service; do
    [[ ! -e "$p" && ! -L "$p" ]] || exit 2
done
official_paths=(/usr/local/bin/xboard-node /usr/local/bin/xbctl /etc/systemd/system/xboard-node.service /etc/xboard-node /var/lib/xboard-node)
official_snapshot(){
    for p in "${official_paths[@]}"; do
        if [[ -f "$p" ]]; then sha256sum "$p"
        elif [[ -d "$p" ]]; then stat -c '%n %u %g %a %Y' "$p"
        else printf 'absent %s\n' "$p"; fi
    done
}
official_before=$(official_snapshot)
(cd "$bundle" && sha256sum -c SHA256SUMS.txt)
if bash "$installer" install "$binary" "$(printf '%064d' 0)" machine "$cli_digest"; then echo 'bad node checksum accepted' >&2; exit 1; fi
if bash "$installer" install "$binary" "$digest" machine "$(printf '%064d' 0)"; then echo 'bad CLI checksum accepted' >&2; exit 1; fi
bash "$installer" install "$binary" "$digest" machine "$cli_digest"
ctl=/usr/local/bin/xbctl-snell
test "$(systemctl show xboard-node-snell.service -p ActiveState --value)" = inactive
test "$(systemctl is-enabled xboard-node-snell.service || true)" = disabled
conf=/etc/xboard-node-snell
state=/var/lib/xboard-node-snell
fixture=$(mktemp -d)
server_pid=''
cleanup(){
    systemctl stop xboard-node-snell.service >/dev/null 2>&1 || true
    [[ -z "$server_pid" ]] || kill "$server_pid" 2>/dev/null || true
    rm -rf -- "$fixture"
}
trap cleanup EXIT
umask 077
printf '%064d\n' 1 > "$fixture/token"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=127.0.0.1' -addext 'subjectAltName=IP:127.0.0.1' -keyout "$fixture/key.pem" -out "$fixture/ca.pem" >/dev/null 2>&1
chmod 0600 "$fixture/ca.pem"
cat > "$fixture/panel.py" <<'PY'
import http.server, json, pathlib, ssl, sys
p=pathlib.Path(sys.argv[1])
token=(p/"token").read_text().strip()
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def do_POST(self):
        if self.path!="/api/v2/server/snell/native/inventory" or self.headers.get("Authorization")!="Bearer "+token:
            self.send_error(403); return
        self.rfile.read(int(self.headers["Content-Length"]))
        body=json.dumps({"scope_id":1,"kind":"machine","native_machine_id":1,"nodes":[]}).encode()
        self.send_response(200); self.send_header("Content-Type","application/json"); self.send_header("Content-Length",str(len(body))); self.end_headers(); self.wfile.write(body)
srv=http.server.ThreadingHTTPServer(("127.0.0.1",0),Handler)
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(p/"ca.pem",p/"key.pem");srv.socket=ctx.wrap_socket(srv.socket,server_side=True)
(p/"port").write_text(str(srv.server_port))
srv.serve_forever()
PY
python3 "$fixture/panel.py" "$fixture" &
server_pid=$!
for i in $(seq 1 50); do [[ ! -s "$fixture/port" ]] || break; sleep .1; done
test -s "$fixture/port"
panel="https://127.0.0.1:$(cat "$fixture/port")"
"$ctl" --help | grep -F 'billing inspect'
"$ctl" version | grep -F 'xbctl-snell m6-preview'
"$ctl" bind-machine --panel-url "$panel" --scope-id 1 --machine-id 1 --token-file "$fixture/token" --ca-file "$fixture/ca.pem"
"$ctl" config check
"$ctl" config show --output json > "$fixture/config-view"
python3 - "$fixture/config-view" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
assert d["mode"]=="machine" and d["machine_id"]==1 and d["scope_id"]==1
assert "token" not in d and "token_file" not in d
PY
if "$ctl" config init --mode machine --panel-url "$panel" --scope-id 2 --machine-id 1 --token-file "$fixture/token"; then echo 'existing binding overwritten'; exit 1; fi
systemd-analyze verify /etc/systemd/system/xboard-node-snell.service
"$ctl" list --output json > "$fixture/list"
python3 - "$fixture/list" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]));assert d["inventory"]=="authenticated" and d["nodes"]==[]
PY
"$ctl" service start
for i in $(seq 1 50); do [[ ! -f "$state/.machine-recovery-required" ]] || break; sleep .1; done
test -f "$state/.machine-recovery-required"
"$ctl" status --output json > "$fixture/status"
python3 - "$fixture/status" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]));assert d["service"]["active_state"]=="active"
assert d["local"]["machine_marker"]=="active_run" and d["local"]["inventory"]=="authenticated"
PY
"$ctl" service enable
"$ctl" service disable
"$ctl" service stop
test ! -e "$state/.machine-recovery-required"
"$ctl" recovery check
"$ctl" billing pending --output json > "$fixture/billing"
if "$ctl" health --output json > "$fixture/health"; then echo 'stopped service reported healthy'; exit 1; fi
"$ctl" bind remove machine-1 --yes
test -f "$conf/config.detached.json" && test ! -e "$conf/config.json"
"$ctl" bind restore --yes
test -f "$conf/config.json"
"$ctl" upgrade --file "$binary" --sha256 "$digest" --cli-file "$cli" --cli-sha256 "$cli_digest"
test -f /usr/local/bin/xboard-node-snell.previous
test -f /usr/local/bin/xbctl-snell.previous
"$ctl" rollback
touch "$state/.machine-recovery-required"
if "$ctl" start; then echo 'recovery marker ignored'; exit 1; fi
if "$ctl" upgrade --file "$binary" --sha256 "$digest"; then echo 'recovery marker ignored'; exit 1; fi
if "$ctl" uninstall --yes; then echo 'recovery marker ignored'; exit 1; fi
rm -- "$state/.machine-recovery-required"
touch "$conf/.upgrade-in-progress"
if "$ctl" start; then echo 'interrupted upgrade marker ignored'; exit 1; fi
rm -- "$conf/.upgrade-in-progress"
printf 'preserve accounting fixture\n' > "$state/retained-fixture"
"$ctl" uninstall --yes
test ! -e /usr/local/bin/xboard-node-snell
test ! -e /usr/local/bin/xbctl-snell
test ! -e /etc/systemd/system/xboard-node-snell.service
test -f "$state/retained-fixture"
test -f "$conf/token"
# Exercise the exact one-command wrapper with a disposable local bundle.
rm -rf -- "$state" "$conf"
XSE_INSTALL_CI=1 XSE_RELEASE_BUNDLE="$bundle" GITHUB_ACTIONS=true bash deploy/snell/install-snell.sh \
  --panel "$panel" --token "$(cat "$fixture/token")" --scope-id 1 --machine-id 1 --ca-file "$fixture/ca.pem"
test "$(systemctl is-active xboard-node-snell.service)" = active
test "$(systemctl is-enabled xboard-node-snell.service)" = enabled
"$ctl" service stop
"$ctl" service disable
"$ctl" uninstall --yes
test "$official_before" = "$(official_snapshot)"
echo 'PASS compiled CLI, native-style binding, actual systemd lifecycle, local TLS inventory, paired upgrade/rollback, state-preserving uninstall and one-command installer'
