# Validation

Release validation performed on 4 December 2026.

- 139 standalone regression tests passed on Python 3.13.
- 88 integration tests are collected per NetBox target. The coexistence-only test
  runs in its dedicated job and is skipped in standalone installations.
- Supported targets: NetBox 4.5.9/4.5.10 with Python 3.12, and 4.6.10/4.7.6 with
  Python 3.13. Every job performs installation, system checks, fresh migrations,
  schema-drift checks and integration tests using PostgreSQL 16 and Redis 7.
- Dedicated NetBox 4.5.9 job installs the legacy v1.9.2 plugin alongside the new
  application, migrates both, verifies distinct inventory/URLs and runs the suite.
- Local Linux/NetBox 4.7.6 run: 88 tests, successful; one coexistence-only skip.
- Browser review: 18 pages returned HTTP 200 without JavaScript errors or desktop
  overflow. Template prefill, SAN synchronization and single native Changelog tabs
  passed; dashboard, CSR generation and certificate details fit a phone viewport.
- Wheel and source distribution build, Twine metadata checks, required package data,
  fresh-schema/namespace checks and stale-module exclusion passed.
- pip-audit found no known vulnerabilities in the declared crypto/HTTP requirements.

Final implementation revision: `ba3564b`.
Matrix evidence: https://github.com/Fokkert/netbox-certificates/actions/runs/47334727369
The release workflow repeats this matrix against the published tag before uploading.

The tests cover import/export, immutable material, CSR generation, shared-key bundle
identity and concurrent reconciliation, logical CA preservation, requested contacts,
native pages/APIs, scoped relationships and findings, GraphQL permissions, signed
CRL/OCSP evidence and delegated responders, fallback and last-verified timestamps,
disabled checks, multi-URL probes, notification retries/claims, secret-safe events,
key/settings audit, key rotation, retention and a real slow HTTP response deadline.
Query budgets cover group traversal, disabled evaluation and settings snapshots.

Limitations: no production deployment or legacy data transfer was performed. Real
organizational CA, SMTP and Mattermost services were unavailable; external transport
payloads and outcomes use synthetic fixtures/mocks. This is not a production-scale
load benchmark or an independent security audit. Host NetBox dependency maintenance
remains the responsibility of the NetBox deployment.

Source-checkout runs report staticfiles.W004 because upstream documentation assets
are not built in CI; this does not indicate missing plugin static assets.
