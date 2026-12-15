# Changelog

## 0.1.0 — 2026-12-15

- Package a systemd unit template and `sdv-signer-install-service` command with
  preview, unit verification, atomic installation and explicit replacement.
  Manage runtime/state directories and journal logging, preserve graceful
  backend shutdown with `KillMode=mixed`, and bound shutdown to 60 seconds.
- Handle SIGTERM and SIGINT through an orderly foreground-service shutdown:
  finish active order processing, bound socket waits, close the socket and
  database, and restore previous signal handlers. Verify both signals in
  idle, silent-client and active-signing subprocess tests.
- Add standard logging for signer startup paths, readiness, shutdown and errors,
  with configurable CLI verbosity via `--log-level` (default: `INFO`).
- Extract signer and delivery into an independent `src/` layout distribution.
- Include schemas, examples, diagnostic programs and both test suites.
- Exclude `obsolete/` and the test module that imports its request handler.
- Group Delivery and Signing under `sdv.org.signer.delivery` and
  `sdv.org.signer.signing`, with a shared local protocol at the parent level.
- Update the CLI entrypoint, imports and schema packaging for the new layout.
- Remove the legacy public protocol and schemas; migrate policy and transport
  tests to the supported local and public Delivery messages.
