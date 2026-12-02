#!/usr/bin/env bash
# Trusted, local M6 preview bundles only. Never downloads or auto-starts.
set -euo pipefail
umask 077
account=xboard-node-snell
bin=/usr/local/bin/xboard-node-snell
previous=/usr/local/bin/xboard-node-snell.previous
cli=/usr/local/bin/xbctl-snell
cli_previous=/usr/local/bin/xbctl-snell.previous
helperdir=/usr/local/libexec/xboard-node-snell
helper=$helperdir/install.sh
unit=xboard-node-snell.service
unitfile=/etc/systemd/system/$unit
conf=/etc/xboard-node-snell
state=/var/lib/xboard-node-snell
marker=$conf/.upgrade-in-progress
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
stage=''
cli_stage=''
cleanup(){ [[ -z "$stage" ]] || rm -f -- "$stage"; [[ -z "$cli_stage" ]] || rm -f -- "$cli_stage"; }
trap cleanup EXIT
fail(){ echo "ERROR: $*" >&2; exit 1; }
usage(){
    cat >&2 <<'HELP'
Usage (root, verified local bundle):
  install.sh install /path/to/xboard-node-snell NODE_SHA256 node|machine CLI_SHA256
  install.sh upgrade /path/to/xboard-node-snell NODE_SHA256 [CLI_PATH CLI_SHA256]
  install.sh rollback
  install.sh uninstall   # preserves configuration, user and all state
HELP
    exit 2
}
[[ $EUID == 0 ]] || fail 'root required'
[[ $# -gt 0 ]] || usage
command -v systemctl >/dev/null || fail 'systemd required'
command -v flock >/dev/null || fail 'flock required'
lock=/run/lock/xboard-node-snell-install.lock
if [[ ! -e "$lock" && ! -L "$lock" ]]; then
    (set -o noclobber; : > "$lock") || fail 'cannot create edition operation lock'
fi
[[ -f "$lock" && ! -L "$lock" && "$(stat -c '%u:%a' "$lock")" == 0:600 ]] || fail 'invalid operation lock'
exec 9<>"$lock"
flock -n 9 || fail 'another Snell installation operation is active'

# Edition paths must be regular files/directories, never aliases to native paths.
for p in "$bin" "$previous" "$cli" "$cli_previous" "$unitfile" "$conf" "$state" "$helperdir" "$helper" "$marker"; do
    [[ ! -L "$p" ]] || fail "symlinked edition path: $p"
done
for p in "$conf" "$state" "$helperdir"; do
    [[ ! -e "$p" || -d "$p" ]] || fail "not a directory: $p"
done
for p in "$bin" "$previous" "$cli" "$cli_previous" "$unitfile" "$helper"; do
    [[ ! -e "$p" || ( -f "$p" && "$(stat -c %u "$p")" == 0 ) ]] || fail "untrusted edition file: $p"
done
[[ ! -e "$marker" ]] || fail 'interrupted install/upgrade marker exists; inspect binaries and accounting offline'
stage_file(){
    local src=$1 expected=$2 dest=$3 actual
    [[ "$expected" =~ ^[a-fA-F0-9]{64}$ ]] || fail 'invalid SHA256'
    [[ -f "$src" && ! -L "$src" ]] || fail 'local regular binary required'
    install -m 0755 -o root -g root -- "$src" "$dest"
    actual=$(sha256sum -- "$dest"); actual=${actual%% *}
    [[ "$actual" == "${expected,,}" ]] || fail 'binary checksum mismatch'
}
stage_node(){
    stage=$(mktemp /usr/local/bin/.xboard-node-snell-stage.XXXXXXXX)
    stage_file "$1" "$2" "$stage"
}
stage_ctl(){
    cli_stage=$(mktemp /usr/local/bin/.xbctl-snell-stage.XXXXXXXX)
    stage_file "$1" "$2" "$cli_stage"
}
node_version(){
    local output
    output=$(runuser -u "$account" -- "$stage" version) || fail 'candidate version check failed'
    [[ "$output" == 'xboard-node-snell m6-preview '* ]] || fail 'not a Snell Edition M6 candidate'
    printf '%s\n' "${output#xboard-node-snell m6-preview }"
}
ctl_version(){
    local output first
    output=$(runuser -u "$account" -- "$cli_stage" version) || fail 'candidate CLI version check failed'
    first=${output%%$'\n'*}
    [[ "$first" == 'xbctl-snell m6-preview '* ]] || fail 'compiled Snell CLI required'
    printf '%s\n' "${first#xbctl-snell m6-preview }"
}
account_check(){
    local home shell uid
    IFS=: read -r _ _ uid _ _ home shell < <(getent passwd "$account") || fail 'edition account missing'
    [[ "$uid" != 0 && "$home" == "$state" && ( "$shell" == /usr/sbin/nologin || "$shell" == /sbin/nologin ) ]] ||
        fail 'existing edition account is not a dedicated non-login account'
    [[ "$(id -gn "$account")" == "$account" ]] || fail 'unexpected edition primary group'
}
inactive(){
    [[ -f "$unitfile" ]] || fail 'edition unit not installed'
    [[ "$(systemctl show "$unit" -p ActiveState --value)" == inactive ]] ||
        fail 'stop the Snell Edition cleanly before changing installation'
    [[ "$(systemctl show "$unit" -p Result --value)" == success ]] ||
        fail 'previous service stop failed; review accounting before proceeding'
    [[ "$(systemctl show "$unit" -p MainPID --value)" == 0 ]] || fail 'edition process still exists'
    [[ ! -e "$state/.machine-recovery-required" && ! -L "$state/.machine-recovery-required" ]] ||
        fail 'machine recovery marker exists'
    [[ "$(stat -c '%u:%a' "$conf")" == 0:750 ]] || fail 'configuration directory not root controlled'
}
validate_candidate_config(){
    local mode
    account_check
    node_version >/dev/null
    mode=$(sed -n 's/^XSE_CHECK=//p' "$conf/service.env")
    case "$mode" in check|machine-check) ;; *) fail 'invalid installed service mode';; esac
    runuser -u "$account" -- "$stage" "$mode" --config "$conf/config.json" ||
        fail 'candidate cannot read installed configuration'
}
begin_change(){
    (set -o noclobber; printf '%s\n' 'Interrupted operation if retained; manual review required.' > "$marker") ||
        fail 'cannot create operation marker'
    sync -f "$conf"
}
end_change(){
    sync -f /usr/local/bin
    sync -f "$helperdir"
    sync -f /etc/systemd/system
    rm -- "$marker"
    sync -f "$conf"
}
backup_pair(){
    local tmpb tmpc
    tmpb=$(mktemp /usr/local/bin/.xboard-node-snell-previous.XXXXXXXX)
    tmpc=$(mktemp /usr/local/bin/.xbctl-snell-previous.XXXXXXXX)
    install -m 0755 -o root -g root -- "$bin" "$tmpb"
    install -m 0755 -o root -g root -- "$cli" "$tmpc"
    mv -T -- "$tmpb" "$previous"
    mv -T -- "$tmpc" "$cli_previous"
}
case "$1" in
    install)
        [[ $# == 5 ]] || usage
        case "$4" in node) check=check; run=run;; machine) check=machine-check; run=machine-run;; *) usage;; esac
        [[ ! -e "$bin" && ! -e "$previous" && ! -e "$cli" && ! -e "$cli_previous" && ! -e "$unitfile" && ! -e "$helperdir" ]] ||
            fail 'edition already installed; use upgrade or reconcile partial install'
        [[ -f "$here/xbctl-snell" && -f "$here/$unit" ]] || fail 'incomplete compiled installation bundle'
        [[ ! -e "$conf" && ! -e "$state" ]] ||
            fail 'existing configuration/state retained; fresh install refuses to overwrite it'
        stage_node "$2" "$3"
        stage_ctl "$here/xbctl-snell" "$5"
        if ! getent passwd "$account" >/dev/null; then
            useradd --system --user-group --home-dir "$state" --shell /usr/sbin/nologin "$account"
        fi
        account_check
        nv=$(node_version); cv=$(ctl_version); [[ "$nv" == "$cv" ]] || fail 'Node and CLI revision mismatch'
        install -d -m 0750 -o root -g "$account" "$conf"
        install -d -m 0700 -o "$account" -g "$account" "$state"
        install -d -m 0755 -o root -g root "$helperdir"
        begin_change
        printf 'XSE_CHECK=%s\nXSE_RUN=%s\n' "$check" "$run" > "$conf/service.env"
        chown root:root "$conf/service.env"; chmod 0600 "$conf/service.env"
        mv -T -- "$stage" "$bin"; stage=''
        mv -T -- "$cli_stage" "$cli"; cli_stage=''
        install -m 0755 -o root -g root -- "$here/install.sh" "$helper"
        install -m 0644 -o root -g root -- "$here/$unit" "$unitfile"
        systemctl daemon-reload
        end_change
        echo 'Installed compiled CLI and isolated preview. Use xbctl-snell config init; service not started or enabled.'
        ;;
    upgrade)
        [[ $# == 3 || $# == 5 ]] || usage
        inactive
        [[ -f "$bin" && -f "$cli" && -f "$helper" ]] || fail 'compiled CLI installation missing; use a separately reviewed migration'
        stage_node "$2" "$3"
        validate_candidate_config
        if [[ $# == 5 ]]; then
            stage_ctl "$4" "$5"
            nv=$(node_version); cv=$(ctl_version); [[ "$nv" == "$cv" ]] || fail 'Node and CLI revision mismatch'
        fi
        begin_change
        backup_pair
        mv -T -- "$stage" "$bin"; stage=''
        if [[ -n "$cli_stage" ]]; then mv -T -- "$cli_stage" "$cli"; cli_stage=''; fi
        end_change
        echo 'Upgrade complete; service remains stopped. Previous Node/CLI pair retained.'
        ;;
    rollback)
        [[ $# == 1 ]] || usage
        inactive
        [[ -f "$previous" && -f "$cli_previous" && -f "$bin" && -f "$cli" ]] || fail 'previous pair unavailable'
        expected=$(sha256sum -- "$previous"); expected=${expected%% *}
        stage_node "$previous" "$expected"
        expected=$(sha256sum -- "$cli_previous"); expected=${expected%% *}
        stage_ctl "$cli_previous" "$expected"
        validate_candidate_config
        ctl_version >/dev/null
        begin_change
        mv -T -- "$stage" "$bin"; stage=''
        mv -T -- "$cli_stage" "$cli"; cli_stage=''
        end_change
        echo 'Previous Node/CLI pair restored. State/config unchanged; service remains stopped.'
        ;;
    uninstall)
        [[ $# == 1 ]] || usage
        inactive
        systemctl disable "$unit"
        rm -f -- "$bin" "$previous" "$cli" "$cli_previous" "$unitfile" "$helper"
        rmdir -- "$helperdir"
        systemctl daemon-reload
        echo "Edition removed. Retained $conf, $state and service user $account."
        ;;
    *) usage ;;
esac
