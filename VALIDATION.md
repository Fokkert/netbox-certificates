# Validation

Version 2.0.0 validation performed on 4 December 2026.

- 139 standalone regression tests passed on Python 3.13.
- 92 integration tests passed on each of NetBox 4.5.9/4.5.10 with Python 3.12,
  and 4.6.10/4.7.6 with Python 3.13, PostgreSQL 16 and Redis 7. Every job performs
  installation, system checks, fresh migrations and schema-drift checks.
- A further key-rotation command regression passed locally with the four other
  configuration/UI settings tests. The release workflow repeats all 93 integration
  tests on each supported NetBox version before permitting the PyPI upload.
- New coverage verifies encryption-only configuration, persisted monitoring masters,
  invalid network-policy rejection, UI policy changes used by outbound requests,
  notifications without a configured URL, and protected-file key rotation.
- Local historical-schema rehearsal applied the supplied legacy v1.9.2 migration
  graph, inserted synthetic certificate inventory, confirmed legacy-schema rejection,
  reversed only that application's migrations, then installed the replacement schema.
  System checks and migration parity passed. This exercises the historical graph
  using an alias for its serialized default callable, not a production deployment.
- Browser review: 20 pages returned HTTP 200 without JavaScript errors or desktop
  overflow. Monitoring/revocation switches and network policy persisted through UI
  submissions; the security settings page also fit a 390-pixel viewport.
- Wheel/sdist builds, Twine metadata, package data and namespace checks passed.
  Dependency audit passed in CI.

Implementation matrix: [GitHub Actions run 47342398105](https://github.com/Fokkert/netbox-certificates/actions/runs/47342398105)
at revision `ace8c9e6c45d403f8001ac7f0db90d598a6aed2b`. The release workflow repeats
validation against the final published tag, including the additional rotation test
and corrected source-manifest paths.

The retained suite covers imports/exports, material immutability, CSR generation,
shared-key bundles and concurrent reconciliation, logical CA preservation, requested
contacts, native UI/API and GraphQL permissions, signed CRL/OCSP evidence and fallback,
disabled work, service probes, notification claims/retries, secret-safe events, audit,
retention and a real slow HTTP response deadline.

Limitations: no production deployment or user data transfer was performed. Real
organizational CA, SMTP and Mattermost services were unavailable; external transport
payloads and outcomes use synthetic fixtures/mocks. This is not a production-scale
load benchmark or independent security audit. Other host versions are untested.

Source-checkout runs report staticfiles.W004 because upstream documentation assets
are not built in CI; plugin static assets are packaged and browser-tested.
