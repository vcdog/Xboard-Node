#!/usr/bin/env bash
# Disposable GitHub runner only. Never exercise this on a real node.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "$EUID" == 0 && "${XSE_INSTALL_CI:-}" == 1 ]] || exit 2
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
binary=${1:?candidate binary required}
digest=$(sha256sum -- "$binary"); digest=${digest%% *}
for p in /etc/xboard-node-snell /var/lib/xboard-node-snell /usr/local/bin/xboard-node-snell /usr/local/bin/xbctl-snell /etc/systemd/system/xboard-node-snell.service; do
    [[ ! -e "$p" && ! -L "$p" ]] || exit 2
done
# Record any preexisting official paths without touching them.
official_before=$(for p in /usr/local/bin/xboard-node /usr/local/bin/xbctl /etc/systemd/system/xboard-node.service; do
    if [[ -f "$p" ]]; then sha256sum "$p"; else printf 'absent %s\n' "$p"; fi
done)
if bash "$here/install.sh" install "$binary" "$(printf '%064d' 0)" machine; then
    echo 'bad checksum accepted' >&2; exit 1
fi
bash "$here/install.sh" install "$binary" "$digest" machine
test "$(systemctl show xboard-node-snell.service -p ActiveState --value)" = inactive
test "$(systemctl is-enabled xboard-node-snell.service || true)" = disabled
account=xboard-node-snell
conf=/etc/xboard-node-snell
state=/var/lib/xboard-node-snell
printf '%064d\n' 1 > "$conf/token"
cat > "$conf/config.json" <<'JSON'
{"panel_url":"https://panel.example.invalid","scope_id":1,"native_machine_id":1,"token_file":"/etc/xboard-node-snell/token","state_dir":"/var/lib/xboard-node-snell"}
JSON
chown "$account:$account" "$conf/token" "$conf/config.json"
chmod 0600 "$conf/token" "$conf/config.json"
systemd-analyze verify /etc/systemd/system/xboard-node-snell.service
/usr/local/bin/xbctl-snell check
/usr/local/bin/xbctl-snell version
bash "$here/install.sh" upgrade "$binary" "$digest"
test -f /usr/local/bin/xboard-node-snell.previous
bash "$here/install.sh" rollback
touch "$state/.machine-recovery-required"
if bash "$here/install.sh" upgrade "$binary" "$digest"; then echo 'recovery marker ignored'; exit 1; fi
if bash "$here/install.sh" uninstall; then echo 'recovery marker ignored'; exit 1; fi
rm -- "$state/.machine-recovery-required"
printf 'preserve accounting fixture\n' > "$state/retained-fixture"
bash "$here/install.sh" uninstall
test ! -e /usr/local/bin/xboard-node-snell
test ! -e /usr/local/bin/xbctl-snell
test ! -e /etc/systemd/system/xboard-node-snell.service
test -f "$state/retained-fixture"
test -f "$conf/token"
official_after=$(for p in /usr/local/bin/xboard-node /usr/local/bin/xbctl /etc/systemd/system/xboard-node.service; do
    if [[ -f "$p" ]]; then sha256sum "$p"; else printf 'absent %s\n' "$p"; fi
done)
test "$official_before" = "$official_after"
echo 'PASS actual isolated systemd installation, checksum rejection, upgrade, rollback, recovery gate and state-preserving uninstall'
