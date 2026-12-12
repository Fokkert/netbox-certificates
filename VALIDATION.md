# Validation

Version 2.4.0 was tested on 12 December 2026.

## Local checks

- 138 standalone tests passed.
- 127 integration tests passed on NetBox 4.7.6, Python 3.13, PostgreSQL 16 and Redis 7. Django detected no pending plugin model changes.
- A local SMTP relay accepted a multipart email. Additional tests exercised TCP refusal, SMTP 535 and 550 responses, missing STARTTLS support and an untrusted TLS certificate. Tests check that failures retain useful codes and exclude passwords and raw replies.
- The permission tests cover view-only access, visibility of matching records, hidden private-key actions and separate saves and resets for monitoring and notifications.
- Browser checks loaded 18 pages in both themes at 1440 and 390 pixels. All 72 requests returned HTTP 200 without page-level horizontal overflow, clipped action labels or JavaScript errors. Checks included the NetBox plugin details page, history tabs, public material, extensions, forms and Logs.

## Release checks and limits

GitHub Actions runs the NetBox 4.7.6 suite on Python 3.12 and 3.13 with fresh migrations, schema checks, package validation and dependency auditing before the PyPI upload. See [CI runs](https://github.com/Fokkert/netbox-certificates/actions).

Tests used synthetic inventory and a local mail server. Verify routing, authentication, CA trust and actual mailbox receipt in your deployment. No production mail server or production certificate material was used. The local NetBox source checkout lacks the optional generated documentation directory, which produces a static files warning.
