# Validation

Version 2.0.0 validation is in progress. The previous 1.0.0 evidence remains in Git
history and does not attest to the renamed application. Publishing remains blocked
until the four-version matrix and replacement checks finish.

139 standalone regression tests pass. Integration coverage targets NetBox
4.5.9/4.5.10 on Python 3.12 and 4.6.10/4.7.6 on Python 3.13, PostgreSQL 16 and Redis 7.
New regressions cover UI network policy validation, persisted monitoring switches,
encryption-only configuration and notifications without a configured URL.
