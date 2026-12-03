#!/usr/bin/env bash
# Destructive fixture cleanup ONLY on a disposable GitHub Actions runner.
# Build and use the real previously pinned M6 Shell installation.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "$EUID" == 0 && "${XSE_INSTALL_CI:-}" == 1 ]] || exit 2
umask 077
bundle=$(realpath "${1:?compiled bundle required}")
old=$(realpath "${2:?legacy bundle required}")
installer=$bundle/install.sh
conf=/etc/xboard-node-snell
state=/var/lib/xboard-node-snell
bin=/usr/local/bin/xboard-node-snell
cli=/usr/local/bin/xbctl-snell
unit=xboard-node-snell.service
unitfile=/etc/systemd/system/$unit
helperdir=/usr/local/libexec/xboard-node-snell
backup=$conf/.legacy-m6-backup
account=xboard-node-snell
digest(){ sha256sum -- "$1" | cut -d' ' -f1; }
newnode=$(digest "$bundle/xboard-node-snell")
newcli=$(digest "$bundle/xbctl-snell")
oldnode=$(digest "$old/xboard-node-snell")
oldcli=$(digest "$old/xbctl-snell")
oldunit=$(digest "$old/$unit")
refuse(){ if "$@"; then echo 'unexpected migration acceptance' >&2; exit 1; fi; }
migrate(){ bash "$installer" migrate-legacy "$bundle/xboard-node-snell" "$newnode" "$newcli" "$oldnode" "$oldcli" "$oldunit"; }
for p in "$conf" "$state" "$bin" "$cli" "$unitfile" "$helperdir" "$bin.previous" "$cli.previous"; do
    [[ ! -e "$p" && ! -L "$p" ]] || exit 2
done
# Seed native sentinel paths only when the disposable runner has none.
# Keep its service running with a constant PID through both migrations.
native_paths=(/etc/xboard-node /var/lib/xboard-node /usr/local/bin/xboard-node /usr/local/bin/xbctl /etc/systemd/system/xboard-node.service)
for p in "${native_paths[@]}"; do [[ ! -e "$p" && ! -L "$p" ]] || exit 2; done
install -d -m 0700 /etc/xboard-node /var/lib/xboard-node
printf 'native config sentinel\n' >/etc/xboard-node/fixture
printf 'native state sentinel\n' >/var/lib/xboard-node/fixture
printf '#!/bin/sh\nexit 0\n' >/usr/local/bin/xboard-node
printf '#!/bin/sh\nexit 0\n' >/usr/local/bin/xbctl
chmod 0755 /usr/local/bin/xboard-node /usr/local/bin/xbctl
cat >/etc/systemd/system/xboard-node.service <<'UNIT'
[Unit]
Description=Native coexistence sentinel (CI only)
[Service]
ExecStart=/bin/sleep infinity
UNIT
chmod 0644 /etc/systemd/system/xboard-node.service
systemctl daemon-reload
systemctl start xboard-node.service
native_pid=$(systemctl show xboard-node.service -p MainPID --value)
[[ "$native_pid" -gt 0 ]]
native_digest=$(sha256sum /etc/xboard-node/fixture /var/lib/xboard-node/fixture /usr/local/bin/xboard-node /usr/local/bin/xbctl /etc/systemd/system/xboard-node.service)
cleanup_native(){
    systemctl stop xboard-node.service || true
    rm -f -- /etc/xboard-node/fixture /var/lib/xboard-node/fixture /usr/local/bin/xboard-node /usr/local/bin/xbctl /etc/systemd/system/xboard-node.service
    rmdir -- /etc/xboard-node /var/lib/xboard-node || true
    systemctl daemon-reload
}
trap cleanup_native EXIT
for mode in node machine; do
    bash "$old/install.sh" install "$old/xboard-node-snell" "$oldnode" "$mode"
    test "$(systemctl show "$unit" -p ActiveState --value)" = inactive
    if [[ "$mode" == node ]]; then
        selector='"node_id":11'
        target=$state
    else
        selector='"native_machine_id":7'
        target=$state/node-11
        install -d -o "$account" -g "$account" -m 0700 "$target"
    fi
    printf '%064d\n' 1 >"$conf/token"
    printf '{"panel_url":"https://panel.example.invalid","scope_id":1,%s,"token_file":"%s/token","state_dir":"%s"}\n' "$selector" "$conf" "$state" >"$conf/config.json"
    checkpoint=$target/traffic-state.json
    printf '{"origin":"https://panel.example.invalid","scope_id":1,"node_id":11,"billing":true,"generation":"%032d","totals":{"1":[100,200]},"pending":[]}\n' 1 >"$checkpoint"
    touch "$target/.accounting.lock"
    chown "$account:$account" "$conf/token" "$conf/config.json" "$checkpoint" "$target/.accounting.lock"
    chmod 0600 "$conf/token" "$conf/config.json" "$checkpoint" "$target/.accounting.lock"
    "$cli" check
    cp -- "$bin" "$bin.previous"
    chmod 0755 "$bin.previous"
    before=$(sha256sum "$conf/config.json" "$conf/token" "$conf/service.env" "$checkpoint" "$target/.accounting.lock")
    refuse bash "$installer" migrate-legacy "$bundle/xboard-node-snell" "$newnode" "$newcli" "$(printf '%064d' 0)" "$oldcli" "$oldunit"
    systemctl enable "$unit"
    refuse migrate
    systemctl disable "$unit"
    touch "$state/.machine-recovery-required"
    refuse migrate
    rm -- "$state/.machine-recovery-required"
    # Hold a real accounting lock; migration must not create or alter it.
    exec 8<>"$target/.accounting.lock"
    flock -n 8
    refuse migrate
    flock -u 8
    exec 8>&-
    # Valid pending evidence is not a clean migration checkpoint.
    cp "$checkpoint" "$target/fixture-save"
    printf '{"origin":"https://panel.example.invalid","scope_id":1,"node_id":11,"billing":true,"generation":"%032d","totals":{"1":[100,200]},"pending":[{"node_id":11,"report_id":"%032d","rows":[{"user_id":1,"upload":3,"download":4}],"grants":{"1":"%064d"}}]}\n' 1 2 3 >"$checkpoint"
    pending=$(digest "$checkpoint")
    refuse migrate
    test "$(digest "$checkpoint")" = "$pending"
    cat "$target/fixture-save" >"$checkpoint"
    rm -- "$target/fixture-save"
    test "$before" = "$(sha256sum "$conf/config.json" "$conf/token" "$conf/service.env" "$checkpoint" "$target/.accounting.lock")"
    test "$(digest "$bin")" = "$oldnode"
    test "$(digest "$cli")" = "$oldcli"
    test ! -e "$backup"
    test ! -e "$conf/.upgrade-in-progress"
    migrate
    test "$(digest "$bin")" = "$newnode"
    test "$(digest "$cli")" = "$newcli"
    test "$(digest "$backup/xboard-node-snell")" = "$oldnode"
    test "$(digest "$backup/xbctl-snell")" = "$oldcli"
    test "$(digest "$backup/$unit")" = "$oldunit"
    test "$(digest "$backup/xboard-node-snell.previous")" = "$oldnode"
    (cd "$backup" && sha256sum -c SHA256SUMS.txt)
    test "$(stat -c %a "$backup")" = 700
    test ! -e "$bin.previous"
    test ! -e "$cli.previous"
    test ! -e "$conf/.upgrade-in-progress"
    test "$(systemctl show "$unit" -p ActiveState --value)" = inactive
    test "$(systemctl is-enabled "$unit" || true)" = disabled
    "$cli" config check
    refuse "$cli" recovery check
    refuse "$cli" start
    "$cli" billing pending --output json >/dev/null
    # Cross-generation rollback must not silently restore the Shell.
    refuse "$cli" rollback
    refuse migrate
    test "$before" = "$(sha256sum "$conf/config.json" "$conf/token" "$conf/service.env" "$checkpoint" "$target/.accounting.lock")"
    # The actual installed unit blocks a direct systemd start with the marker.
    touch "$conf/.upgrade-in-progress"
    systemctl start "$unit"
    test "$(systemctl show "$unit" -p ActiveState --value)" = inactive
    rm -- "$conf/.upgrade-in-progress"
    "$cli" uninstall --yes
    test -f "$backup/xbctl-snell"
    test -f "$checkpoint"
    test "$before" = "$(sha256sum "$conf/config.json" "$conf/token" "$conf/service.env" "$checkpoint" "$target/.accounting.lock")"
    test "$native_pid" = "$(systemctl show xboard-node.service -p MainPID --value)"
    test "$native_digest" = "$(sha256sum /etc/xboard-node/fixture /var/lib/xboard-node/fixture /usr/local/bin/xboard-node /usr/local/bin/xbctl /etc/systemd/system/xboard-node.service)"
    echo "PASS real legacy $mode installation migration, guarded unit, unchanged checkpoint/config, native sentinel coexistence"
    # Remove ONLY disposable fixture paths after confirming uninstall.
    [[ ! -e "$bin" && ! -e "$cli" && ! -e "$unitfile" && ! -e "$helperdir" ]] || exit 1
    rm -rf -- "$conf" "$state"
done
cleanup_native
trap - EXIT
echo 'PASS both legacy modes and retained-state uninstall without native service restart'
