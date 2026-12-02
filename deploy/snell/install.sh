#!/usr/bin/env bash
# Install only a local, independently verified M6 candidate. No network
# fetches, no official installer, no automatic startup or credential setup.
set -euo pipefail
umask 077
account=xboard-node-snell
bin=/usr/local/bin/xboard-node-snell
previous=/usr/local/bin/xboard-node-snell.previous
cli=/usr/local/bin/xbctl-snell
unit=xboard-node-snell.service
unitfile=/etc/systemd/system/$unit
conf=/etc/xboard-node-snell
state=/var/lib/xboard-node-snell
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
stage=''
cleanup(){ [[ -z "$stage" ]] || rm -f -- "$stage"; }
trap cleanup EXIT
fail(){ echo "ERROR: $*" >&2; exit 1; }
usage(){
    echo 'Usage (root):' >&2
    echo '  install.sh install /path/to/xboard-node-snell SHA256 node|machine' >&2
    echo '  install.sh upgrade /path/to/xboard-node-snell SHA256' >&2
    echo '  install.sh rollback' >&2
    echo '  install.sh uninstall   # preserves configuration, user and all state' >&2
    exit 2
}
[[ $EUID == 0 ]] || fail 'root required'
[[ $# -gt 0 ]] || usage
command -v systemctl >/dev/null || fail 'systemd required'
command -v flock >/dev/null || fail 'flock required'
exec 9>/run/lock/xboard-node-snell-install.lock
flock -n 9 || fail 'another Snell installation operation is active'

# Fixed root-owned installation paths. Reject symlinked edition paths;
# never resolve an edition path into an ordinary Xboard directory.
for p in "$bin" "$previous" "$cli" "$unitfile" "$conf" "$state"; do
    [[ ! -L "$p" ]] || fail "symlinked edition path: $p"
done
for p in "$conf" "$state"; do
    [[ ! -e "$p" || -d "$p" ]] || fail "not a directory: $p"
done
for p in "$bin" "$previous" "$cli" "$unitfile"; do
    [[ ! -e "$p" || -f "$p" ]] || fail "not a regular file: $p"
done

stage_binary(){
    local src=$1 expected=$2 actual
    [[ "$expected" =~ ^[a-fA-F0-9]{64}$ ]] || fail 'invalid SHA256'
    [[ -f "$src" ]] || fail 'local binary missing'
    stage=$(mktemp /usr/local/bin/.xboard-node-snell-stage.XXXXXXXX)
    install -m 0755 -o root -g root -- "$src" "$stage"
    actual=$(sha256sum -- "$stage"); actual=${actual%% *}
    [[ "$actual" == "${expected,,}" ]] || fail 'binary checksum mismatch'
}
check_binary(){
    local output
    output=$(runuser -u "$account" -- "$stage" version) || fail 'candidate version check failed'
    [[ "$output" == 'xboard-node-snell m6-preview '* ]] || fail 'not a Snell Edition M6 candidate'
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
    [[ ! -e "$state/.machine-recovery-required" && ! -L "$state/.machine-recovery-required" ]] ||
        fail 'machine recovery marker exists'
}
validate_candidate_config(){
    local mode
    account_check
    check_binary
    mode=$(sed -n 's/^XSE_CHECK=//p' "$conf/service.env")
    case "$mode" in check|machine-check) ;; *) fail 'invalid installed service mode';; esac
    runuser -u "$account" -- "$stage" "$mode" --config "$conf/config.json" ||
        fail 'candidate cannot read installed configuration'
}
case "$1" in
    install)
        [[ $# == 4 ]] || usage
        case "$4" in node) check=check; run=run;; machine) check=machine-check; run=machine-run;; *) usage;; esac
        [[ ! -e "$bin" && ! -e "$previous" && ! -e "$cli" && ! -e "$unitfile" ]] ||
            fail 'edition already installed; use upgrade or reconcile partial install'
        [[ -f "$here/xbctl-snell" && -f "$here/$unit" ]] || fail 'incomplete installation bundle'
        [[ ! -e "$conf" && ! -e "$state" ]] ||
            fail 'existing configuration/state retained; fresh install refuses to overwrite it'
        stage_binary "$2" "$3"
        if ! getent passwd "$account" >/dev/null; then
            useradd --system --user-group --home-dir "$state" --shell /usr/sbin/nologin "$account"
        fi
        account_check
        check_binary
        install -d -m 0750 -o root -g "$account" "$conf"
        install -d -m 0700 -o "$account" -g "$account" "$state"
        printf 'XSE_CHECK=%s\nXSE_RUN=%s\n' "$check" "$run" > "$conf/service.env"
        chown root:root "$conf/service.env"; chmod 0600 "$conf/service.env"
        # CLI is root-operated. systemd reads the root-only environment file.
        mv -T -- "$stage" "$bin"; stage=''
        install -m 0755 -o root -g root -- "$here/xbctl-snell" "$cli"
        install -m 0644 -o root -g root -- "$here/$unit" "$unitfile"
        systemctl daemon-reload
        echo 'Installed isolated preview. Create owner-only config/token, then xbctl-snell check. Service not started or enabled.'
        ;;
    upgrade)
        [[ $# == 3 ]] || usage
        inactive
        [[ -f "$bin" ]] || fail 'edition binary missing'
        stage_binary "$2" "$3"
        validate_candidate_config
        # Keep the previous locally installed binary. No config or state rewrite.
        backup=$(mktemp /usr/local/bin/.xboard-node-snell-previous.XXXXXXXX)
        install -m 0755 -o root -g root -- "$bin" "$backup"
        mv -T -- "$backup" "$previous"
        mv -T -- "$stage" "$bin"; stage=''
        echo 'Binary upgraded; service remains stopped. Previous binary retained.'
        ;;
    rollback)
        [[ $# == 1 ]] || usage
        inactive
        [[ -f "$previous" && -f "$bin" ]] || fail 'previous binary unavailable'
        expected=$(sha256sum -- "$previous"); expected=${expected%% *}
        stage_binary "$previous" "$expected"
        validate_candidate_config
        mv -T -- "$stage" "$bin"; stage=''
        echo 'Previous binary restored. State/config unchanged; service remains stopped.'
        ;;
    uninstall)
        [[ $# == 1 ]] || usage
        inactive
        systemctl disable "$unit"
        rm -f -- "$bin" "$previous" "$cli" "$unitfile"
        systemctl daemon-reload
        echo "Edition removed. Retained $conf, $state and service user $account."
        ;;
    *) usage ;;
esac
