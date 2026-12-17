# M6 standalone executable (development preview)

M6.2 first increment: independent Linux binary cmd/xboard-node-snell, built with the same pinned core and compatibility dependencies as M5.3-R. The default configuration path is /etc/xboard-node-snell/config.json. No original dispatcher registration, installer, systemd service, public listener or automatic startup.

Create the config, token and optional CA files with owner-only mode 0600, and state directory mode 0700, all owned by the same dedicated service user. Protect all ancestor directories from untrusted writers. Do not reuse ordinary node state. The secret is read from token_file rather than CLI arguments, environment or log output.

Example schema (placeholders, not real credentials):
```json
{
  "panel_url":"https://panel.example.invalid",
  "scope_id":1,
  "node_id":11,
  "token_file":"/etc/xboard-node-snell/token",
  "state_dir":"/var/lib/xboard-node-snell/node-11",
  "refresh_seconds":10,
  "sample_milliseconds":1000,
  "devices":false,
  "enable_udp":false
}
```

### Watch discovery

Omit `watch` to let a billing node discover Watch from a validated HTTPS snapshot. This applies to Machine children too. A single `X-Snell-Watch: 1` enables WSS on the same verified panel origin. The client uses HTTP/1.1 Upgrade at `/api/v2/server/snell/native/watch` with its existing Scope credential. No extra hostname, port or credential is required.

An explicit `false` opts out locally. An explicit `true` also supports older panels that omit the header. A value of `0` or an ambiguous header disables Watch even with explicit `true`. The network installer keeps its existing `--watch` preference. The CLI reports `watch_mode` as `auto`, `enabled` or `disabled`. This is a preference, not a live connection count.

Changing the panel switch requires no node restart. Watch hints trigger a new HTTPS snapshot. Optional runtime samples can use WSS. HTTPS refresh, lease expiry, authorization and settlement continue independently.

Use check to validate local configuration without contacting the panel. Use run only against a scoped, billing-enabled synthetic preview node. SIGINT/SIGTERM invokes the existing durable accounting shutdown; failed persistence or settlement exits nonzero, never discard the state directory. The process stays bound to loopback. TLS verification is mandatory; optional ca_file replaces the trust roots. No arbitrary routes, custom inbounds, strict quota mode, public subscription or machine supervisor in this increment. A process-level CI fixture exercises a real binary, TCP echo payload, TLS control, immutable receipt, exclusive accounting lock, and SIGTERM. This is an isolated mock panel contract, not live Laravel binary acceptance.

CI candidate. Do not deploy to production.

## M6.5 Machine supervisor (candidate)
Use the same private configuration with native_machine_id (required) instead of node_id, and a separate 0700 machine state root. Commands machine-check and machine-run. A separate extension scope token and native Machine identity are required; the ordinary Machine token is never accepted. Poll authenticated inventory, start one isolated child per authorized node, revoke removed nodes with parallel SIGTERM, retain each node-N/traffic-state.json, and isolate failed children without stopping healthy siblings. A fsynced recovery marker blocks automatic restart after abnormal supervisor exits. No auto-clearing: inspect the complete pending receipts, accounting state and any surviving children offline before an operator clears it. Invalid/failed inventory stops children; child snapshots independently enforce leases. Never run two supervisors for the same scope or use a node's standalone state concurrently. Preview only; no public bind. The 16-node inventory limit is not a verified throughput capacity; shared panel rate limits and large-machine load still need acceptance. CI adds strict identity validation and actual two-node wire/settlement tests against a TLS fixture; real Laravel supervisor process acceptance remains a separate gate.

### Settlement failure and recovery

The live billing sender retries the exact durable FIFO head after 250 ms and 750 ms for temporary network failures and HTTP 408, 429, 500, 502, 503 or 504. Only a verified receipt removes the head. Shutdown never resends an already rejected or exhausted head. An operator replay remains a separate one-shot action.

After transient exhaustion the failed listener closes and checkpoints its remaining usage. Only a controlled temporary exit can schedule a replacement. The supervisor rechecks authenticated inventory and the same-boot private checkpoint, then waits for the child to lock its writer and replay pending reports before admission. Delays are at least 5, 10 and 20 seconds, rounded up to an inventory poll. A process running for ten minutes gets a fresh budget on its next incident.

Inspect the service journal for node ID and settlement events (retry_transport, retry_http, recovered, exhausted, rejected) or an isolation reason. A signal, crash, disputed receipt, unproven checkpoint or exhausted recovery budget requires review. Unresolved nodes stay isolated across inventory refreshes and prevent maintenance acknowledgement and clean marker removal. Preserve the marker, inspect the ledger and reconcile with the panel before manual recovery. Never delete a pending report or assign a new ID to resolve a retry.

## M6.6 isolated installation candidate
Only use an independently verified local candidate bundle from the exact Node commit; no curl-to-shell and no ordinary installer. Root installs the dedicated non-login service account, separate binary, xbctl-snell, and xboard-node-snell.service. Choose node or machine at installation. The service stays disabled and stopped; create config.json and token as xboard-node-snell mode 0600, with state_dir matching /var/lib/xboard-node-snell (0700). The service uses systemd hardening, no capabilities, no automatic restart, and a bounded graceful stop. Verify all bundle files against the trusted SHA256 manifest before invoking the installer. Example:
```bash
sha256sum -c SHA256SUMS.txt
sudo bash install.sh install ./xboard-node-snell VERIFIED_BINARY_SHA256 machine
# create the private config and token manually; do not place token on CLI
sudo xbctl-snell check
# ONLY on an isolated authorized UAT fixture, not production:
# sudo xbctl-snell start
```
Upgrade and rollback require a clean inactive unit, no machine recovery marker, and a locally valid config. Upgrade changes only the binary and keeps one previous binary. Rollback is binary-only, not a downgrade of DB/accounting schemas; verify cross-version compatibility first. Uninstall preserves the account, configuration and all accounting state; fresh install refuses to overwrite retained paths, so reinstallation requires an explicit reviewed recovery procedure. No automatic recovery, release, remote update, public listener, live systemd traffic acceptance or production deployment. CI tests actual install/upgrade/rollback/uninstall on a disposable runner and produces a Linux amd64 candidate artifact only on success.

## M6.7 first increment: restricted private ingress (candidate)
Optional ingress_preview in standalone node configuration only: {"listen_ip":"10.20.30.40","source_ip":"10.20.30.41","target_port":19090}. The exact private IPv4 address must be assigned locally and match the panel's separately enabled managed-node ingress approval. TCP only, exact private source /32, single disposable local echo destination 127.0.0.1:target_port, reject all other routing, no wildcard/public bind or generic egress. Place the test node on an isolated network with an independent firewall source restriction; application route restriction is not a pre-handshake firewall. Only authenticated applied snapshot user IDs are reported as short-lived readiness; revocation clears readiness best-effort, while the data plane always revokes first. No automatic public subscriptions. The private wire CI exercises actual local non-loopback interface, permitted payload, denied alternate destination, readiness and settlement. Production Internet egress/security, public listener, machine-mode ingress, sustained load and real client-device acceptance remain separate gates.

## M6.6-R diagnostic foundation
Share the same owner-only config decoder between runtime and the upcoming compiled CLI. Local runtime observations contain only applied scope/node, protocol, listener, user count, lease timestamps and process identity; they are not durable billing records or independent reachability evidence. Observations are invalidated on revoke and process exit, and readers reject expired or PID/boot-mismatched records. Accounting inspection reads a bounded atomic checkpoint, validates scope/origin/node and pending report digests, and reports generation-only and pending raw byte counts without exposing grants. The read-only node inventory contract does not issue a billing grant or invoke a snapshot.

## M6.6-R compiled operational CLI
The old shell xbctl-snell is replaced in the bundle by the independent Go binary. Verify the archive and all checksums; the installer now requires both Node and CLI SHA256, e.g. `sudo bash install.sh install ./xboard-node-snell NODE_SHA256 machine CLI_SHA256`. The Linux amd64 bundle is executed in CI; arm64 is cross-built and ELF architecture checked, not native-runtime certified. The CLI supports help, service, local binding, status/list/health and read-only billing/recovery. Run `xbctl-snell --help` for exact commands. Config init uses a root-owned 0600 token source outside the managed config directory and copies it into a service-owner-only file; it refuses any existing config, credential or nonempty state and requires the preselected installed mode. Local detach/restore requires a clean stopped and disabled service and no recovery or pending evidence; never deletes remote identity, rebinds existing state or edits credentials. Upgrade accepts a verified local Node and optional matching CLI pair, keeps the previous pair, and requires the inactive clean unit; rollback is binary-only. The durable interrupted-operation marker blocks systemd startup and further lifecycle changes until explicit offline review. No automatic remote upgrade/purge, no public HTTP health port, no production readiness. Existing shell-only installations require separately reviewed migration; do not use new fresh installer over retained state. For the native-style commands see docs/snell-cli.md in this repository.

## Legacy candidate migration (M6.6-R)
The reviewed `install.sh migrate-legacy` operation supports the exact previous M6 Shell candidate, preserves the existing private binding and accounting bytes, refuses pending or active writers, and archives legacy program/unit files. See repository `docs/snell-cli.md` for exact syntax and old/new trusted digests. Do not use fresh install on retained state or use legacy backups as automatic rollback targets. CI builds the pinned old executable from source and exercises both Node and Machine installations in a disposable systemd runner, with a continuously running native-service sentinel.

## M6.9 Machine operating profile
A Machine scope is limited to 16 managed nodes. Its configuration must use `refresh_seconds: 15` and `sample_milliseconds: 5000`; the compiled CLI chooses these defaults for `config init --mode machine`. The supervisor staggers each child start by 250 ms. This caps nominal snapshots at 64/min and per-node settlement flushes at 192/min at full utilization. The panel settle route is correspondingly limited to 360/min per source. If these settings are reduced or the panel rate limit is lower (including at a reverse proxy), do not deploy the full 16-node profile. Health and load tests must verify actual response codes and pending outbox behavior.

### R5 normal-network candidate installation
The wrapper retains the older pinned loopback UAT path. An explicitly approved R5 prerelease can instead use `--candidate-tag`, `--expected-node`, `--expected-core`, and `--network-listen-ip` together. The archive and inner manifest, build provenance, paired executable revisions, and scoped HTTPS inventory are checked before service activation. For an unreleased candidate, do not invent a tag or direct an operator to the legacy binary. Candidate artifacts and a published prerelease are different states. The real UAT host must have independent credentials/state, configured ingress and egress policies, and a matching enabled panel network contract. No official node files or services are modified.
