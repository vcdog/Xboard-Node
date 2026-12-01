# Snell dev.2 managed inbound preview

Base: cedar2025/Xboard-Node 0a29338e1f102a462363ce3527417029f89bab28.
The current go.mod still points to the cedar2025/sing-box fork at 2e665cb7e295. Do not replace it with the newer official fork blindly: lifecycle, incremental-user, routing and tracking APIs must be reconciled first.

The internal/snell package implements a deterministic loopback-only config builder for one logical node/port, with independent UserKeys and names matching the existing ConnTracker UUID map. It does not activate the protocol, consume the panel API, or enforce package limits. The existing user list must be filtered by Xboard, and a future runtime adapter must keep authorization and tracker state consistent across updates. Keep the user UUID and generated inbound configuration private.

Key contract (experimental): lowercase canonical UUID as HMAC-SHA256 key; UTF-8 message xboard-snell/userkey/v1:<decimal node id>; lowercase hex output. Node 60 and test UUID 123e4567-e89b-42d3-a456-426614174000 produce 6c1e53af0c5406f7ebfd0b9a65b2b439d8a9f11bb764a838a47189e4a8d17b12. Keys are node-scoped and rotate when the UUID changes. Shared node PSK is separate. This is not yet a production credential policy.

Gates before runtime registration: pinned compatible kernel, fail-closed hot updates and empty snapshot handling, authenticated payload traffic counters, TCP and UDP revocation, no unknown-identity accounting bypass, source-IP device gates, speed limiting, Surge/Mihomo compatibility and shared-PSK threat analysis. Test 2000-user config generation separately from real handshake throughput. No release or deployment from this branch.
