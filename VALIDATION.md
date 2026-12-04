# Validation

Version 2.2.0 validation performed on 4 December 2026.

## Automated checks

- 138 standalone regression tests passed on Python 3.13.
- 108 integration tests passed on NetBox 4.7.6 with Python 3.13,
  PostgreSQL 16 and Redis 7.
- Schema parity check passed with no missing migrations.
- Upgrade rehearsal applied migration 0010 to an existing 2.1 database and
  preserved inventory IDs and requester relationships. It removed only the
  retired network policy field.
- Wheel and source distribution built successfully and passed Twine checks.
- Release CI repeats package validation, dependency audit, fresh migrations,
  schema parity, system checks and all integration tests before PyPI publishing.

## Browser checks

- Sixteen settings, activity and editor pages checked at both 1440-pixel and
  390-pixel viewport widths: all HTTP 200, no JavaScript errors, no horizontal
  page overflow and no clipped visible buttons.
- Visually reviewed settings, service editing, activity and the dashboard widget.
- Twelve upcoming certificates appeared as separate dashboard table rows, with
  computed borders verified on every row.
- RSA dropdown selection saved and reloaded successfully.
- Integration coverage verifies invalid RSA values, typed intervals, requester
  labels, activity permissions and independent pagination of consolidated tables.

## Scope and limits

The existing regression suite covers imports/exports, material immutability, CSR
creation, shared-key bundles, permissions, synthetic CRL/OCSP evidence, service
probes, notifications/retries, audit, retention, network destinations and key
rotation. Private IPv4 and IPv6 destinations are tested without an allowlist.

No production deployment or user data transfer was performed. Real organizational
CA, SMTP and Mattermost services were unavailable; external transport payloads and
outcomes use synthetic fixtures/mocks. Production workflow acceptance remains a
separate user review. This is not a production-scale load benchmark or independent
security audit. Only NetBox 4.7.6 was tested for this release.

Source-checkout runs report staticfiles.W004 because upstream documentation assets
are not built locally or in CI; plugin static assets are packaged and browser-tested.
