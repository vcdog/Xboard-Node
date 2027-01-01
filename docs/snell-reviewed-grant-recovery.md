# Reviewed recovery after a grant is superseded

This path is for a managed Snell child with a verified final capture, an empty
outbox, one blocked billing grant and a matching persisted `process_exit`
fault. A changed grant can accompany several kinds of billing change. The
operator must independently review the panel receipt history and the
authorization transition before approving a recovery.

## Approval

In a maintenance window, stop the Machine normally and verify its machine
recovery marker has been released. Preserve the existing state directory, the
fault journal and their backups. Do not use this operation for an unclean
Machine, a dirty child, pending reports, quota ownership or a drain in progress.

Prepare a private root-owned JSON file readable by the dedicated service
account. A root-owned group-readable file must use mode 0640. The approval
contains these fields.

| Field | Evidence |
|---|---|
| Decision | `reconciled_stale_grant` |
| Origin, Scope, Machine, Node | Exact production or test identity from the signed-off audit |
| User, OldGrant, SuccessorGrant | Account and the exact immutable grants confirmed by the panel |
| CheckpointSHA256 | SHA-256 of the whole active checkpoint file |
| FaultTask, FaultDigest | Task and checkpoint digest from the matching original fault journal row |
| ReviewSHA256 | SHA-256 of the independently reviewed receipt and grant evidence retained by the operator |
| Expires | Unix timestamp, at most one hour in the future |

The evidence digest is an audit reference supplied by the reviewer. The binary
verifies the original local checkpoint and current authenticated owner
inventory and snapshot. It does not independently approve the historical
accounting conclusion.

With the supervisor stopped, use the candidate binary as the dedicated
service account and the same service namespace and configuration as the
installed Machine.

```sh
xboard-node-snell machine-recover-grant --config /absolute/private/config.json --approval /absolute/private/review.json
```

The command obtains the Machine lock and child accounting lock before it
reads remote state. It never settles or replays a report. It syncs a hard link
to the original checkpoint before committing the retirement. A second use of
the exact approval before startup is idempotent. Startup still requires a
fresh authorized inventory and a runtime snapshot with the exact successor.
A stop before that snapshot retains the successor requirement. The old grant
remains permanently in the local deny set. Other fault rows remain in place.

## Rejection and compatibility

On failure, leave the active checkpoint, sealed snapshots, and fault journal in
place. Retry only after verifying the returned state and the original evidence.
If retirement has committed, retain a binary that understands retirement
records. Earlier binaries reject the changed checkpoint. Never replace it with
an old snapshot or try to roll it back by removing retirement fields from JSON.

The narrow recovery is intentionally separate from normal retries, offline
report replay, dirty ledger repair and account reset. Authorization withdrawal,
a different successor, unknown final capture, or effects not covered by the
review require a new investigation.

## Docker Desktop end-to-end verification

Use the existing HA HTTP fixture panel archive with its pinned upstream image.
Compile the Linux amd64 Node executable and the machine test binary with
`xboard_snell_preview` and the matching Core and compatibility modules. Run
the following from the Node checkout on the Windows Docker Desktop host.

```text
python scripts/run-reviewed-grant-http.py <extension-checkout> <pinned-panel.tar> <linux-artifact-directory>
```

The artifact directory contains `xboard-node-snell` and `machine.test`.
The runner requires the local Desktop context, uses an unexposed loopback
namespace, seeds synthetic users and destroys the databases on exit. The
fixture constructs a finalized ledger containing the old blocked grant from an
authentic historical settlement. It checks authorization denial and lost ACK
after the actual Laravel commit, passes real Snell V6 traffic, compares both
user and node counters and daily statistics, and verifies Laravel's balanced
receipt audit.
