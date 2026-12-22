# Changelog

## Unreleased — sdv-org-cert (2026-12-22)

- Package the new `sdv.org.cert` TLS server and client independently of the
  earlier Signer/Delivery implementation.
- Add `sdv-org-cert.service` and `sdv_org_cert_install_service`, including
  preview, configuration/TLS preflight, unit validation and atomic installation.
- Add server `--config` and `--check-config` options, unbuffered journal output
  through the unit, and clean asyncio shutdown using systemd's SIGINT.
- Avoid constructing a response when an incomplete client task is cancelled.
- Add configuration examples, office installation instructions and ten service
  tests; preserve previous documentation in `docs/README_SIGNER_DELIVERY.md`.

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
