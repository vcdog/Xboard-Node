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
