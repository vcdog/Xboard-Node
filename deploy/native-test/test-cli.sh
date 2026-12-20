#!/usr/bin/env bash
# Isolated contract tests: all managed paths and service commands are sandboxed.
set -euo pipefail
umask 077

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
source_cli=$here/xbctl-test
root=$(mktemp -d)
mock=$root/mock-bin
calls=$root/systemctl.calls
service_state=$root/service.state
enabled_state=$root/enabled.state
cleanup() { rm -rf -- "$root"; }
trap cleanup EXIT

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
expect_contains() { grep -F -- "$2" <<<"$1" >/dev/null || fail "missing output: $2"; }
expect_fail_contains() {
    local expected=$1 output
    shift
    if output=$("$@" 2>&1); then fail "command unexpectedly succeeded: $*"; fi
    expect_contains "$output" "$expected"
}

mkdir -p -- "$mock" "$root/usr/local/bin" "$root/etc/systemd/system" \
    "$root/var/backups" "$root/run/lock" "$root/etc/xboard-node-test" "$root/var/lib/xboard-node-test"
unit=$root/etc/systemd/system/xboard-node-test.service
binary=$root/usr/local/bin/xboard-node-test
cli=$root/usr/local/bin/xbctl-test
backup=$root/var/backups/xboard-node-test
printf '[Service]\nUser=xboard-node-test\n' > "$unit"
printf 'active\n' > "$service_state"
printf 'enabled\n' > "$enabled_state"
: > "$calls"

real_stat=$(command -v stat)
export TEST_ROOT=$root TEST_UNIT=$unit TEST_BINARY=$binary TEST_BACKUP_DIR=$backup
export TEST_CALLS=$calls TEST_STATE_FILE=$service_state TEST_ENABLED_FILE=$enabled_state REAL_STAT=$real_stat

cat > "$mock/systemctl" <<'MOCK'
#!/usr/bin/env bash
set -eu
printf '%s\n' "$*" >> "$TEST_CALLS"
case "$1" in
    show)
        case "$4" in
            FragmentPath) printf '%s\n' "$TEST_UNIT" ;;
            DropInPaths) printf '\n' ;;
            User) printf 'xboard-node-test\n' ;;
            ExecStart) printf '{ path=%s ; argv[]=%s -health-loopback ; }\n' "$TEST_BINARY" "$TEST_BINARY" ;;
            ActiveState) cat "$TEST_STATE_FILE" ;;
            SubState) if [[ $(cat "$TEST_STATE_FILE") == active ]]; then echo running; else echo dead; fi ;;
            MainPID) if [[ $(cat "$TEST_STATE_FILE") == active ]]; then echo 4242; else echo 0; fi ;;
            UnitFileState) cat "$TEST_ENABLED_FILE" ;;
            *) exit 2 ;;
        esac
        ;;
    start|restart) printf 'active\n' > "$TEST_STATE_FILE" ;;
    stop) printf 'inactive\n' > "$TEST_STATE_FILE" ;;
    disable) printf 'disabled\n' > "$TEST_ENABLED_FILE" ;;
    daemon-reload) : ;;
    *) exit 2 ;;
esac
MOCK

cat > "$mock/curl" <<'MOCK'
#!/usr/bin/env bash
case ${HEALTH_MODE:-healthy} in
    healthy) printf '{"status":"ok"}\n'; exit 0 ;;
    unhealthy) exit 22 ;;
    reject-new)
        if grep -q 'new-bad' "$TEST_BINARY" 2>/dev/null; then exit 22; fi
        printf '{"status":"ok"}\n'
        exit 0
        ;;
    *) exit 2 ;;
esac
MOCK

cat > "$mock/journalctl" <<'MOCK'
#!/usr/bin/env bash
printf '%s\n' \
  'normal test message' \
  'Authorization: Bearer bearer-secret-value' \
  'token=token-secret-value password: password-secret-value' \
  'url=https://alice:hunter2@example.invalid/path?secret=query-secret-value' \
  'opaque=0123456789abcdef0123456789abcdef0123456789abcdef'
MOCK

cat > "$mock/flock" <<'MOCK'
#!/usr/bin/env bash
exit 0
MOCK

cat > "$mock/chown" <<'MOCK'
#!/usr/bin/env bash
exit 0
MOCK

cat > "$mock/install" <<'MOCK'
#!/usr/bin/env bash
set -eu
directory=0 mode=755
args=()
while (($#)); do
    case "$1" in
        -d) directory=1; shift ;;
        -m) mode=$2; shift 2 ;;
        -o|-g) shift 2 ;;
        --) shift; while (($#)); do args+=("$1"); shift; done ;;
        *) args+=("$1"); shift ;;
    esac
done
if ((directory)); then
    mkdir -p -- "${args[@]}"
    chmod "$mode" -- "${args[@]}"
else
    ((${#args[@]} == 2)) || exit 2
    cp -- "${args[0]}" "${args[1]}"
    chmod "$mode" -- "${args[1]}"
fi
MOCK

cat > "$mock/stat" <<'MOCK'
#!/usr/bin/env bash
set -eu
if [[ ${1:-} == -c ]]; then
    format=$2; shift 2
    [[ ${1:-} != -- ]] || shift
    target=${1:?}
    case "$format" in
        %u) echo 0; exit 0 ;;
        %u:%a)
            if [[ "$target" == "$TEST_BACKUP_DIR" ]]; then echo 0:700
            elif [[ "$target" == "$TEST_ROOT/run/lock/xboard-node-test.lock" || "$target" == "$TEST_BACKUP_DIR/"* ]]; then echo 0:600
            else echo 0:755
            fi
            exit 0
            ;;
    esac
fi
exec "$REAL_STAT" "$@"
MOCK

cat > "$mock/runuser" <<'MOCK'
#!/usr/bin/env bash
set -eu
[[ $1 == -u && $3 == -- ]] || exit 2
shift 3
exec "$@"
MOCK

cat > "$mock/timeout" <<'MOCK'
#!/usr/bin/env bash
shift
exec "$@"
MOCK

chmod 0755 -- "$mock"/*

# Rewrite only fixed filesystem roots into the disposable sandbox. The
# production helper itself has no environment-controlled path overrides.
sed \
    -e "s|PATH=/usr/sbin:/usr/bin:/sbin:/bin|PATH=$mock:/usr/sbin:/usr/bin:/sbin:/bin|" \
    -e "s|/usr/local/bin|$root/usr/local/bin|g" \
    -e "s|/etc/systemd/system|$root/etc/systemd/system|g" \
    -e "s|/etc/xboard-node-test|$root/etc/xboard-node-test|g" \
    -e "s|/var/lib/xboard-node-test|$root/var/lib/xboard-node-test|g" \
    -e "s|/var/backups|$root/var/backups|g" \
    -e "s|/run/lock|$root/run/lock|g" \
    -e 's/    \[\[ ${EUID:-$(id -u)} == 0 \]\] || fail .*/    :/' \
    "$source_cli" > "$cli"
chmod 0755 -- "$cli"

bash -n "$source_cli"
bash -n "$cli"

cat > "$binary" <<'BIN'
#!/usr/bin/env bash
[[ ${1:-} == -v ]] && { echo 'xboard-node-test old'; exit 0; }
exit 2
BIN
chmod 0755 -- "$binary"

output=$("$cli" list)
expect_contains "$output" 'Target: https://cloud-test.ijeko.com'
expect_contains "$output" 'Machine: 15'
expect_contains "$output" 'Service: active'
expect_contains "$output" 'Health: healthy'

output=$("$cli" status)
expect_contains "$output" 'ActiveState: active'
expect_contains "$output" 'MainPID: 4242'
expect_contains "$output" 'Health: healthy'

expect_fail_contains 'Usage:' "$cli" start unexpected
expect_fail_contains 'Usage:' "$cli" logs 10

output=$("$cli" logs)
expect_contains "$output" 'normal test message'
expect_contains "$output" '[REDACTED]'
for secret in bearer-secret-value token-secret-value password-secret-value hunter2 query-secret-value 0123456789abcdef0123456789abcdef; do
    [[ "$output" != *"$secret"* ]] || fail "logs exposed $secret"
done
[[ $(wc -l <<<"$output") -le 100 ]] || fail 'logs were not bounded'

candidate=$root/candidate-good
cat > "$candidate" <<'BIN'
#!/usr/bin/env bash
[[ ${1:-} == -v ]] && { echo 'xboard-node-test new-good'; exit 0; }
[[ ${1:-} == -h ]] && { echo '  -health-loopback'; exit 0; }
exit 2
BIN
chmod 0755 -- "$candidate"
digest=$(sha256sum -- "$candidate"); digest=${digest%% *}
expect_fail_contains 'SHA256 mismatch' "$cli" upgrade "$candidate" "$(printf '%064d' 0)"
ln -s -- "$candidate" "$root/candidate-link"
if [[ -L "$root/candidate-link" ]]; then
    expect_fail_contains 'non-symlink' "$cli" upgrade "$root/candidate-link" "$digest"
else
    rm -f -- "$root/candidate-link"
    grep -F '[[ -f "$source" && ! -L "$source" ]]' "$source_cli" >/dev/null ||
        fail 'candidate symlink guard missing'
fi

candidate_no_loopback=$root/candidate-no-loopback
cat > "$candidate_no_loopback" <<'BIN'
#!/usr/bin/env bash
[[ ${1:-} == -v ]] && { echo 'xboard-node-test no-loopback'; exit 0; }
[[ ${1:-} == -h ]] && { echo 'usage: xboard-node'; exit 0; }
exit 2
BIN
chmod 0755 -- "$candidate_no_loopback"
no_loopback_digest=$(sha256sum -- "$candidate_no_loopback"); no_loopback_digest=${no_loopback_digest%% *}
expect_fail_contains 'does not support required -health-loopback' \
    "$cli" upgrade "$candidate_no_loopback" "$no_loopback_digest"

output=$("$cli" upgrade "$candidate" "$digest")
expect_contains "$output" 'Upgrade complete and healthy: xboard-node-test new-good'
grep -F 'new-good' "$binary" >/dev/null || fail 'upgrade did not install candidate'
grep -F 'old' "$backup/xboard-node-test.previous" >/dev/null || fail 'upgrade did not retain prior binary'
(cd "$backup" && sha256sum -c --status xboard-node-test.previous.sha256) || fail 'backup digest invalid'

output=$("$cli" rollback)
expect_contains "$output" 'Rollback complete and healthy'
grep -F 'old' "$binary" >/dev/null || fail 'rollback did not restore prior binary'
grep -F 'new-good' "$backup/xboard-node-test.previous" >/dev/null || fail 'rollback did not retain replaced binary'

bad=$root/candidate-bad
cat > "$bad" <<'BIN'
#!/usr/bin/env bash
[[ ${1:-} == -v ]] && { echo 'xboard-node-test new-bad'; exit 0; }
[[ ${1:-} == -h ]] && { echo '  -health-loopback'; exit 0; }
exit 2
BIN
chmod 0755 -- "$bad"
bad_digest=$(sha256sum -- "$bad"); bad_digest=${bad_digest%% *}
export HEALTH_MODE=reject-new
expect_fail_contains 'previous binary restored and healthy' "$cli" upgrade "$bad" "$bad_digest"
unset HEALTH_MODE
grep -F 'old' "$binary" >/dev/null || fail 'failed upgrade did not restore prior binary'
[[ $(cat "$service_state") == active ]] || fail 'failed upgrade did not recover active service'

mv -- "$binary" "$binary.saved"
ln -s -- "$binary.saved" "$binary"
if [[ -L "$binary" ]]; then
    expect_fail_contains 'symlinked test path' "$cli" start
    rm -- "$binary"
else
    rm -f -- "$binary"
    grep -F '[[ ! -L "$1" ]]' "$source_cli" >/dev/null || fail 'managed-path symlink guard missing'
fi
mv -- "$binary.saved" "$binary"

printf 'keep-config\n' > "$root/etc/xboard-node-test/retained"
printf 'keep-state\n' > "$root/var/lib/xboard-node-test/retained"
expect_fail_contains 'Usage:' "$cli" uninstall
output=$("$cli" uninstall --confirm)
expect_contains "$output" 'Preserved'
[[ ! -e "$binary" && ! -e "$cli" && ! -e "$unit" ]] || fail 'uninstall retained a dedicated program file'
[[ -f "$root/etc/xboard-node-test/retained" && -f "$root/var/lib/xboard-node-test/retained" ]] ||
    fail 'uninstall removed config or state'
[[ -f "$backup/xboard-node-test.previous" ]] || fail 'uninstall removed rollback backup'
grep -E '(^| )xboard-node\.service( |$)' "$calls" >/dev/null && fail 'helper touched the production service'

echo 'PASS isolated fixed-target lifecycle, redaction, pinned upgrade, health revert, rollback and preserving uninstall'
