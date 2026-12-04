# Validation

Version 2.3.0 validation performed on 4 December 2026.

## Automated checks

- 138 standalone regression tests passed locally on Python 3.13.
- 114 integration tests passed locally on NetBox 4.7.6, Python 3.13,
  PostgreSQL 16 and Redis 7.
- New regressions exercise the real health-scan POST twice with imported
  certificates, a private key and a CSR. The scanner is not mocked.
- Public PEM detail rendering, protected private-key material, old extension-tab
  redirects, inactive destination fields, credential preservation, successful/failed
  test-send logs, safe SMTP 535 diagnostics and email formatting are covered.
- Wheel/sdist builds, Twine metadata and packaged assets passed local checks.
- Release CI gates PyPI publishing on NetBox 4.7.6 with both Python 3.12 and 3.13,
  fresh migrations, schema parity, system checks, all integration tests, standalone
  tests, package checks and dependency audit.
- This release changes no database models or migrations. Existing 2.2.0 data and
  the existing encryption key are retained.

## Browser and email checks

- Nine pages reviewed at 1440 and 390 pixels in both light and dark mode: 36 HTTP
  200 responses, no horizontal overflow, clipped visible buttons or JavaScript errors.
- Reviewed the redesigned Overview, settings cards and hover colors, unified logs,
  channel editing and certificate detail pages. The Overview preserves top inventory
  cards and replaces the lower layout with an action queue and status sidebar.
- Email, webhook and Mattermost selections show only their own field groups.
  A webhook channel saved successfully through the browser.
- Rendered the actual email template with synthetic data and visually verified
  black/green colors, object ID, readable timestamps and removed boilerplate.

## Scope and limits

No production deployment or user data transfer was performed. The user's SMTP
server was not accessible; SMTP rejection tests use controlled exceptions and
verify the recorded diagnostics. Live organizational CA, SMTP and Mattermost
acceptance remains a deployment check. Screenshots use synthetic local records.

Other NetBox versions were not tested for this release. Source-checkout checks
report staticfiles.W004 because upstream documentation assets are not built;
plugin assets are packaged and browser-tested.
