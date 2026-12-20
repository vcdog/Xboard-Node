#!/usr/bin/env bash
# Fresh installation only. No upstream installer, shared config or shared CLI.
set -euo pipefail
set +x
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
fail() { echo "install-test: $*" >&2; exit 1; }
[[ $# == 2 && $1 == /* && $2 =~ ^[0-9a-f]{64}$ ]] ||
  fail 'usage: install-test.sh /absolute/path/to/binary SHA256 < machine-token-file'
(( EUID == 0 )) || fail 'root required'
[[ ! -t 0 ]] || fail 'supply machine token via stdin'
src=$(cd -- "$(dirname -- "$0")/deploy/native-test" && pwd -P)
unit=xboard-node-test.service
user=xboard-node-test
conf=/etc/xboard-node-test
state=/var/lib/xboard-node-test
bin=/usr/local/bin/xboard-node-test
cli=/usr/local/bin/xbctl-test
service=/etc/systemd/system/$unit
for tool in systemctl systemd-analyze flock sha256sum ss curl useradd runuser; do
  command -v "$tool" >/dev/null || fail "missing $tool"
done
lock=/run/lock/xboard-node-test.lock
if [[ ! -e $lock ]]; then
  (set -o noclobber; : > "$lock") || fail 'cannot create operation lock'
fi
[[ -f $lock && ! -L $lock && $(stat -c '%u:%a' "$lock") == 0:600 ]] || fail 'unsafe operation lock'
exec 9<>"$lock"
flock -n 9 || fail 'another test operation is running'
[[ -f $1 && ! -L $1 && -x $1 ]] || fail 'invalid binary'
[[ $(sha256sum < "$1") == "$2  -" ]] || fail 'SHA-256 mismatch'
for f in "$src/config.yml" "$src/$unit" "$src/xbctl-test"; do
  [[ -f $f && ! -L $f ]] || fail 'missing install asset'
done
for dest in "$conf" "$state" "$bin" "$cli" "$service" "$service.d" /run/systemd/system/"$unit.d"; do
  [[ ! -e $dest && ! -L $dest ]] || fail "refusing to overwrite $dest"
done
[[ $(systemctl show -p LoadState --value "$unit") == not-found ]] || fail 'test unit already exists'
if getent passwd "$user" >/dev/null || getent group "$user" >/dev/null; then
  fail 'dedicated test account already exists'
fi
# Fail before writing anything if an existing TCP or UDP listener owns a UAT port.
for port in 65531 41682 41683 41684; do
  busy=$(ss -H -lntu "sport = :$port") || fail 'port inspection failed'
  [[ -z $busy ]] || fail "port $port occupied"
done
IFS= read -r secret || [[ -n ${secret:-} ]] || fail 'empty token'
[[ $secret =~ ^[a-zA-Z0-9_-]{20,128}$ ]] || fail 'invalid token format'
# No pre-existing paths or account are adopted. Undo only this fresh install.
created_user=0
unit_written=0
undo() {
  local rc=$?
  trap - EXIT
  set +e
  if (( unit_written )); then
    systemctl disable --now "$unit"
    rm -f -- "$service"
    systemctl daemon-reload
  fi
  rm -f -- "$bin" "$cli" "$conf/config.yml" "$conf/credentials.env"
  rmdir -- "$conf" "$state" 2>/dev/null
  if (( created_user )) && [[ ! -d $state ]]; then userdel "$user"; fi
  echo 'Installation failed. Non-empty test state is retained for inspection.' >&2
  exit "$rc"
}
trap undo EXIT
useradd --system --user-group --no-create-home --home-dir "$state" --shell /usr/sbin/nologin "$user"
created_user=1
install -d -m 0750 -o root -g "$user" "$conf"
install -d -m 0700 -o "$user" -g "$user" "$state"
install -m 0640 -o root -g "$user" "$src/config.yml" "$conf/config.yml"
printf 'XBOARD_TEST_MACHINE_TOKEN=%s\n' "$secret" > "$conf/credentials.env"
unset secret
install -m 0755 "$1" "$bin"
[[ $(sha256sum < "$bin") == "$2  -" ]] || fail 'installed hash mismatch'
help=$(runuser -u "$user" -- "$bin" -h 2>&1) || fail 'binary help failed'
[[ $help == *-health-loopback* ]] || fail 'binary lacks loopback health support'
install -m 0755 "$src/xbctl-test" "$cli"
install -m 0644 "$src/$unit" "$service"
unit_written=1
systemd-analyze verify "$service"
systemctl daemon-reload
systemctl enable --now "$unit"
for ((i=0; i<30; i++)); do
  if systemctl is-active --quiet "$unit" &&
     curl -fsS --noproxy '*' --max-time 2 http://127.0.0.1:65531/healthz 2>/dev/null | grep -q '"status":"ok"'; then
    trap - EXIT
    echo 'Native test service started. Check Machine 15 heartbeat and assigned listeners separately.'
    exit 0
  fi
  sleep 1
done
fail 'test service failed to become healthy'
