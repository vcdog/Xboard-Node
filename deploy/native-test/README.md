# Native Machine 15 on the shared UAT host

This profile is scoped to https://cloud-test.ijeko.com and Machine 15.
Use the dedicated installer only on the intended test host. Never run the
upstream installer to add, remove or upgrade this service. The existing native
and Snell services have their own binaries, configuration and credentials.

## Fresh installation

Use a reviewed checkout on a trusted build host. Build the native executable
using the Linux release tags in the Makefile. Transfer the executable,
install-test.sh and deploy/native-test/ over an authenticated channel to
a root-only staging directory. Record the digest on the build host.

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -mod=readonly \
  -tags 'with_quic with_utls with_wireguard with_acme with_clash_api' \
  -ldflags "-s -w -X main.version=$(git rev-parse --short HEAD)" \
  -o xboard-node-test ./cmd/xboard-node
sha256sum xboard-node-test
bash deploy/native-test/test-cli.sh
```

On the target, confirm the test machine's enabled assignments and available
ports first. Record existing service PIDs, listener ownership and checksums.
Requires systemd with cgroup v2 and socket bind filtering, Bash, iproute2,
curl, util-linux and the standard Linux account tools. Run as root, providing
the test machine token on stdin from a protected source. Do not paste it into
shell arguments or store it in the repository.

```sh
bash install-test.sh "$PWD/xboard-node-test" "$EXPECTED_SHA256" < "$PROTECTED_TOKEN_FILE"
xbctl-test list
xbctl-test status
```

The fresh installer refuses existing test paths, service accounts and occupied
ports. It uses a dedicated unprivileged account, /etc/xboard-node-test for
configuration and a root-only credentials.env, /var/lib/xboard-node-test for
state and /var/backups/xboard-node-test for binary rollback. Only the test
service may be managed by xbctl-test. The native test process uses Xray for
VLESS Encryption. Health listens on 127.0.0.1:65531 only. Permitted explicit
service binds are TCP/UDP 41682–41684 and TCP 65531. The allowlist does not
create nodes or change firewall rules. Check any new assignment against
other host services before extending the unit's allowed ports.

## Acceptance and maintenance

Confirm the expected test PID owns the health socket and each enabled node
listener. Verify a fresh Machine 15 heartbeat and a real client request with
an isolated, expiring test account. Recheck the original PIDs, checksums
and listeners. Local health alone cannot prove panel or user connectivity.

```sh
xbctl-test logs
xbctl-test restart
xbctl-test upgrade /absolute/path/to/reviewed-binary "$EXPECTED_SHA256"
xbctl-test rollback
xbctl-test stop
xbctl-test start
```

Upgrade and rollback require an active test instance and check local health.
Recheck panel sync and traffic separately. To remove only the test service,
use `xbctl-test uninstall --confirm`. This preserves the account, credentials,
state and backups. Review those retained files before any later reinstallation.
