# Validation

Development run, 4 December 2026. Results will be updated at the end of validation.

- Windows Python 3.13.13: 139 standalone regression tests passed.
- Linux Python 3.13, NetBox 4.7.6, Django 6.1.3, PostgreSQL 16, Redis 7:
  fresh migrations and application check passed. NetBox source checkout lacks
  built documentation static files, producing the expected staticfiles.W004 warning.
- Integration suite: 66 tests executed; fixes and rerun in progress.
- Full compatibility matrix, package inspection and dependency audit: pending.

The initial integration run's new feature tests passed, including shared-key bundle
stability, logical CA preservation, native CA/template pages, key rotation,
disabled revocation without network activity, CRL verification, metadata-address
blocking, Mattermost escaping, template generation and multi-URL checks.
This does not certify all edge cases or the complete specification.
