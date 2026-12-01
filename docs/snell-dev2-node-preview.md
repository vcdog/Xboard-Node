# M3 TCP Node preview

The first kernel integration uses the pinned cedar-based sing-box commit 47ed98379c3f11706f26bffe30a808f6ef03560a. The existing Node module graph is unchanged. A disposable CI checkout overlays the patched modules and uses xboard_snell_preview. No native protocol advertisement, production panel API, installer or release.

Start accepts an explicitly constructed local SnellPreviewSpec and binds only loopback. ConnTracker is registered before the box starts. For user updates, validate credentials, prepopulate tracking IDs, atomically update inbound users, close revoked transports and preserve the counter objects. Config changes require a planned restart. CloseUserConnections delegates to the core's physical connection disconnect (it does not revoke authorization by itself).

Snell TCP uses the existing per-user traffic counters and limit callbacks with a wrapper that does not expose zero-copy bypass interfaces. Unknown identities are rejected. Local IP admission is atomic and incorporates fresh remote IP state; it cannot guarantee a globally atomic device limit and IPs are not physical devices. Rate limiter burst-sized partial writes are completed before returning. UDP is explicitly denied at the Node tracker until end-to-end packet direction, cancellation and accounting are tested; upstream tracker UDP unwrap directions need review.

Tests use synthetic users and a local TCP echo target. No real panel entitlement sync or billing test, no surge standard PSK support, no commercial use. Shared PSK plus UserKey security review is a release gate. UserKeys are experimental derived credentials; never distribute a production subscription yet.
