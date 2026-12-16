# xbctl-snell M6 compiled CLI

Run `xbctl-snell --help` for the exact implemented commands. The CLI is separate from upstream xbctl. It operates on one installed scope, not multiple independent service units. A Machine scope contains panel-managed logical node IDs; local commands cannot add or remove children on the panel.

## Setup (isolated UAT only)

Use a trusted archive and verify its checksums. Choose node or machine when installing. Supply both binary digests. The installation stays stopped and disabled. Store the separately issued extension token in a root-owned 0600 source file; never use a token argument. For example:

```sh
sudo xbctl-snell bind-machine --panel-url https://panel.example.invalid \
  --scope-id 11 --machine-id 7 --token-file /root/snell-token
sudo xbctl-snell config check
sudo xbctl-snell config show --output json
sudo xbctl-snell list --output json
```

A private PKI may additionally use `--ca-file` (root-owned private source). Config initialization does not authenticate to the panel or create a grant; list/health contact the existing inventory route only. Configuration is write-once for a new empty state root. To detach, stop and disable the unit, review recovery and pending reports, then `bind remove machine-7 --yes`. Restore only the exact same local binding with `bind restore --yes`. No remote scope deletion or replacement.

## Diagnostics

- status: systemd state, validated local config, authenticated inventory, fresh per-node applied runtime and checkpoint summaries.
- list / instance get: logical nodes from inventory plus retained historical state; unknown runtime is not shown as running.
- The node's private `runtime-status.json` and CLI runtime JSON report `obfs` as `http` for Snell V4/V5 HTTP obfuscation or `none` when Snell obfuscation is off. ShadowTLS remains a separate `transport`. Older files omit `obfs`, shown as `obfs=unknown` in text. Status includes no user PSK, derivation key, token or HTTP host. For a wildcard IPv4 listener, the local health probe connects through loopback.
- health: status plus a bounded TCP reachability probe on the exact configured local listener; zero admitted nodes, absent/expired observations, failed service, pending/invalid evidence or unreachable listeners are degraded (exit 1). It does not verify external client authentication or forwarding.
- billing status/pending/inspect: checkpoint raw generation totals, pending raw reports/bytes and blocked-grant counts. No grant/token/user identity or raw checkpoint dump. The panel owns weighted settled totals; crash-before-checkpoint bytes cannot be recovered by inspection.
- recovery status/check: active supervisor marker vs retained crash marker, invalid/legacy state and pending evidence. Absence of these flags is not proof of no crash loss. Never clears markers. 
- config health-port: reports disabled. No extra HTTP listener.
- service logs: bounded line count or explicit follow.

Text and JSON are stable field names for monitoring. Exit 0 means a command completed (health/check additionally apply their documented checks), 1 operation/diagnostic failure, 2 invalid route/flags. No log output contains token contents by design.

## Lifecycle

Use a verified local bundle, not a network downloader. Paired upgrades recommended:
```sh
sudo xbctl-snell stop
sudo xbctl-snell upgrade --file /secure/bundle/xboard-node-snell --sha256 NODE_SHA256 \
  --cli-file /secure/bundle/xbctl-snell --cli-sha256 CLI_SHA256
sudo xbctl-snell rollback
```
The service remains stopped. Runtime-only upgrade requires reviewed CLI/state compatibility. The installed helper handles upgrades; it is not automatically replaced by the binary upgrade. Retained interrupted-operation markers block startup. Uninstall requires `--yes`, removes the dedicated program/helper/unit only, and retains credentials, state and account. No purge, online release download, auto restart or forced recovery. Native service and config are unchanged.

## Validation boundary

CI executes actual amd64 CLI installation, a TLS mock inventory, systemd start/stop, detach/restore, paired upgrade/rollback, checksum rejection and retained-state uninstall. Runtime tests exercise real Snell wire traffic and diagnostic observations. ARM64 build verification is cross-compile/ELF only. Actual UAT, full React integration, remote update/reinstall migration, production egress, independent end-to-end client health and weighted panel reconciliation remain separate acceptance gates.

## Native monthly statistics
`billing status` and `billing inspect <node-id>` also query the scoped, read-only native monthly statistics endpoint (optional `--month YYYY-MM`; default panel's current month). The output preserves native timezone and exact period bounds; monthly bytes are from native server statistics, not an independent reconciliation of every receipt. `billing pending` stays entirely local and exposes only report ID, row count and raw bytes, not user IDs or grants. Missing/denied panel data is marked unavailable and returns nonzero rather than inventing zero. More than 16 retained node states requires selecting one node. This route requires the corresponding panel extension update; no admin token is stored on the node.

The real Laravel product HTTP workflow now also builds the CLI and checks actual applied listener/inventory observations, settled and retired checkpoint state, native monthly raw node statistics and credential redaction. The native user debit is separately checked by the panel fixture (2x raw traffic); the CLI does not mislabel node bytes as weighted user debit.

## Verified legacy Shell CLI migration
Only the pinned M6 Shell candidate Node `46150cffcf018c2072a72aef792dd54f3a375b4c` is supported. No migration from native Xboard or arbitrary forks. Stop and disable the old unit and verify both the old and new downloaded archives with the reviewed release gate/manifest. Back up private config and state separately; verify clean shutdown and reconcile any pending reports first. From the new verified bundle as root:

```sh
bash install.sh migrate-legacy ./xboard-node-snell NEW_NODE_SHA256 NEW_CLI_SHA256 OLD_NODE_SHA256 OLD_CLI_SHA256 OLD_UNIT_SHA256
```
The three OLD digests must come from the independently verified old archive's SHA256SUMS, not from an untrusted live host. No concurrent direct systemd or runtime actions. The migration refuses unknown or custom units, enabled/running services, pending or incompatible state and writer locks. It preserves config, token and all accounting files, archives the old binaries and unit (and any old predecessor) in `/etc/xboard-node-snell/.legacy-m6-backup` with mode 0700, installs the marker-aware unit and reviewed new lifecycle helper, and leaves the service stopped/disabled. The old Shell archive is **not** a compiled CLI rollback target; it is offline review evidence. The normal paired rollback becomes available after a subsequent paired upgrade. Interrupted migration requires offline inspection, not automatic marker removal. Uninstall retains the archive and state. Review config/check, recovery and panel reconciliation before manual activation.

## M6.9 Machine capacity and control-plane budget
Machine mode is intentionally fixed to a 15-second authorization inventory/snapshot refresh and 5-second traffic checkpoint cadence. With the existing hard 16-node ceiling this bounds steady-state snapshots to about 64/minute and worst-case per-node settlement flushes to about 192/minute, before retries. Child starts are staggered by 250 ms to avoid a synchronized first snapshot. Node mode retains its independent defaults. The panel settle endpoint must therefore allow a bounded 360 requests/minute per source; inventory and snapshots remain at 120/minute. This is a capacity profile, not a guarantee against external proxy/NAT rate limits. Use `--refresh-seconds` / `--sample-milliseconds` only within the enforced Machine profile; nonconforming Machine configs are rejected.
