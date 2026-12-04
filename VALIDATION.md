# Validation

Development run, 4 December 2026. Results will be updated at the end of validation.

- Windows Python 3.13.13: 139 standalone regression tests passed.
- Linux Python 3.13, NetBox 4.7.6, Django 6.1.3, PostgreSQL 16, Redis 7:
  fresh migrations and application check passed. NetBox source checkout lacks
  built documentation static files, producing the expected staticfiles.W004 warning.
- Integration suite: all 76 tests passed against real NetBox 4.7.6/PostgreSQL/Redis.
- Wheel/sdist built successfully; Twine metadata checks and packaged-data/namespace checks passed.
- GitHub CI matrix: all four supported versions passed 74 integration tests at commit 5568c99.
- Dependency audit: no known vulnerabilities in the declared direct transport/crypto requirements.
- The latest local extension suite passed 76 tests; its complete matrix rerun is pending.

The initial integration run's new feature tests passed, including shared-key bundle
stability, logical CA preservation, native CA/template pages, key rotation,
disabled revocation without network activity, CRL verification, metadata-address
blocking, Mattermost escaping, template generation and multi-URL checks.
This does not certify all edge cases or the complete specification.
