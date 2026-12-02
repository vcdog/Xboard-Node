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
