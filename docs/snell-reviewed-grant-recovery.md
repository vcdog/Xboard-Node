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

## Online recovery of several reviewed grants

The online entry point is for one isolated child with a finalized checkpoint,
one or more blocked grants, and a reviewed original outbox. It requires a
supervisor that already supports reviewed batches. The command does not
restart or upgrade the Machine.

```sh
xbctl-snell recovery batch --node-id ID --approval /absolute/private/review.json
xbctl-snell recovery inspect --node-id ID
```

The command queues a task on the root-only Machine socket. The supervisor
runs settlement outside its main loop, with a child writer lock and a bounded
inventory lease. The status may initially show running. Batch failure leaves
the child isolated. Once the recovery commits, current inventory and a
runtime snapshot still control whether and when the listener starts.

The approval has the same Machine, node, checkpoint, fault and independent
audit identities as the single-grant review. Its decision is
`reconciled_batch`. In place of the single-grant fields, provide:

- `Grants` with every blocked grant, its `Old` grant ID, `User` ID and
  `Successor` grant ID. Use an explicit empty string only for a reviewed
  user who is absent in the real snapshot. Each nonempty successor must
  appear for that user in the authenticated snapshot. Never put grant IDs
  in shell arguments or reports.
- `Reports` in original FIFO order, each with its original `ID` and
  canonical `Digest`. A node with an empty outbox uses an empty array.

A supervisor that supports pending-only reviews also accepts an explicit
`"Grants": []` for a finalized `process_exit` checkpoint with zero blocked
grants and at least one pending report. The approval must identify the
entire outbox. An omitted or null grant list and a review with neither
grant changes nor reports are rejected. Every pending grant must still
match the current authenticated snapshot before any report is sent. This
mode preserves the existing retired-grant deny list and seals the original
checkpoint before replay. The new listener still requires current Machine
admission and a fresh runtime snapshot.

The pending-only approval runs against an already compatible supervisor.
Upgrading an older supervisor to add this support is a separate operation.
Once a pending-only review commits, use a binary that supports its
checkpoint format. Older builds such as `db79e60` reject the new record.
The shared `ha1` accounting-family check does not guarantee downgrade
compatibility. Keep the original sealed checkpoint for audit.

Use a root-owned 0640 approval file with the service group and a directory
the service can traverse. The approval has a short Unix-time expiry. Prepare
it only after read-only comparison of the actual ledger and panel receipts.
A separate panel isolation review must remain separate. The batch cannot
automatically waive or settle that review.

Before sending anything, verify the original queue, current grants and
scope, then sync the exact original checkpoint to its sealed path. Every
request uses the original ID and body. A failed transfer or an ACK that
does not attest a full charge keeps the entire queue. Some receipts may
already have committed in the panel. Check them before retrying; accepted
duplicates must retain the same digest. The node publishes a new checkpoint
only after all required ACKs match. Neither the queue nor the blocked
grants may be manually cleared. Use only a binary that understands this
batch checkpoint after it commits.

A production Machine running a previous binary cannot use this action.
Switching that supervisor is a separate deployment operation with its own
service interruption and rollback review.

### UK batch and supervisor cutover fixture

Pass the previous UK supervisor binary as the fourth argument to the Docker
Desktop runner to select the batch fixture. The test requires the released
Linux amd64 326e30b binary and checks its exact SHA-256. It verifies a real TCP
connection refusal between stopping the old supervisor and starting the new
listener. The measured interval is the time between two successful probes
around the planned cutover, not a production outage prediction.

The fixture submits an old-period report to Laravel to create a separate
isolated receipt. It then freezes two synthetic outboxes with seven reports
each, drops the third committed ACK on each node, and verifies the next
recovery request reuses all original identities. The new child serves real
Snell V6 traffic while the healthy sibling keeps the same PID across the
online recovery tasks. User counters, node counters, daily statistics,
receipt digests and the independent review are checked against MariaDB.

Pass `--pending-only` as the fourth argument for the zero-blocked fixture.
It starts a compatible supervisor once, verifies real Snell traffic on two
healthy siblings, then drops the third ACK after Laravel commits. It checks
all seven original report IDs and digests, exact MariaDB totals, and both
sibling PIDs across recovery. The recovered inlet uses a certificate-checked
Shadow-TLS v3 handshake against a local fixture with its original SNI and
listen port.

Append the published Linux amd64 `db79e60` binary after `--pending-only`
to verify the usa-06 upgrade separately. The runner checks the original
binary's revision and SHA-256. Both healthy siblings must accept actual
Snell traffic before and after cutover, with TCP refusal observed between
supervisors. The reported probe gaps are local measurements. The isolated
outbox must remain byte-for-byte unchanged until explicitly reviewed.
