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
  "watch":false,
  "enable_udp":false
}
```

Use check to validate local configuration without contacting the panel. Use run only against a scoped, billing-enabled synthetic preview node. SIGINT/SIGTERM invokes the existing durable accounting shutdown; failed persistence or settlement exits nonzero, never discard the state directory. The process stays bound to loopback. TLS verification is mandatory; optional ca_file replaces the trust roots. No arbitrary routes, custom inbounds, strict quota mode, public subscription or machine supervisor in this increment. A process-level CI fixture exercises a real binary, TCP echo payload, TLS control, immutable receipt, exclusive accounting lock, and SIGTERM. This is an isolated mock panel contract, not live Laravel binary acceptance.

CI candidate. Do not deploy to production.

## M6.5 Machine supervisor (candidate)
Use the same private configuration with native_machine_id (required) instead of node_id, and a separate 0700 machine state root. Commands machine-check and machine-run. A separate extension scope token and native Machine identity are required; the ordinary Machine token is never accepted. Poll authenticated inventory, start one isolated child per authorized node, revoke removed nodes with parallel SIGTERM, retain each node-N/traffic-state.json, and stop on unexpected child exit. A fsynced recovery marker blocks automatic restart after abnormal supervisor exits. No auto-clearing: inspect the complete pending receipts, accounting state and any surviving children offline before an operator clears it. Invalid/failed inventory stops children; child snapshots independently enforce leases. Never run two supervisors for the same scope or use a node's standalone state concurrently. Preview only; no public bind. The 16-node inventory limit is not a verified throughput capacity; shared panel rate limits and large-machine load still need acceptance. CI adds strict identity validation and actual two-node wire/settlement tests against a TLS fixture; real Laravel supervisor process acceptance remains a separate gate.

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
