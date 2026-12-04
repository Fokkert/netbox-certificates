# Validation

Version 2.1.0 validation performed on 4 December 2026.

## Automated checks

- 138 standalone regression tests passed on Python 3.13.
- 101 integration tests passed on each of NetBox 4.5.9/4.5.10 with Python 3.12,
  and 4.6.10/4.7.6 with Python 3.13, PostgreSQL 16 and Redis 7. Each job verifies
  installation, fresh migrations, schema parity and system checks.
- Nine focused UI regression tests passed locally after the final manual-link
  object-picker change. The release workflow repeats all 102 integration tests on
  each supported NetBox version before permitting the PyPI upload.
- Coverage includes structured POST values, template SANs and explicit false values,
  optional browser fields, header preservation and API compatibility, invalid-input
  redisplay, bulk-edit blanks, all model-field columns and secret exclusion.
- Wheel/sdist builds, Twine metadata, package data and dependency audit passed.

[UI implementation matrix](https://github.com/Fokkert/netbox-certificates/actions/runs/47357550466)
at revision `9b9f2a34719d52ee190131921aabc50f656c4863`. The release workflow validates
its final tag, including the additional manual-link selector regression.

## Browser checks

- Twenty inventory, detail, settings and overview pages returned HTTP 200 without
  JavaScript errors or desktop horizontal overflow.
- Seven edit/import/overview pages also passed layout checks. Overview fits a
  390-pixel viewport, and its column configuration dialog opens correctly.
- Recipient/header rows, CSR template subject/SAN/default choices, and alert-rule
  selectors saved and reloaded through the browser without JavaScript errors.
- Source and target IDs on manual links are rendered as named object selectors.

## Scope and limits

The existing regression suite covers imports/exports, material immutability, CSR
creation, shared-key bundles, permissions, synthetic CRL/OCSP evidence, service
probes, notifications/retries, audit, retention, network policy and key rotation.
The legacy replacement rehearsal documented for 2.0.0 remains applicable to legacy
installations; upgrading 2.0.0 to 2.1.0 needs no reset or data reimport.

No production deployment or user data transfer was performed. Real organizational
CA, SMTP and Mattermost services were unavailable; external transport payloads and
outcomes use synthetic fixtures/mocks. Production workflow acceptance remains a
separate user review. This is not a production-scale load benchmark or independent
security audit. Other host versions are untested.

Source-checkout runs report staticfiles.W004 because upstream documentation assets
are not built in CI; plugin static assets are packaged and browser-tested.
