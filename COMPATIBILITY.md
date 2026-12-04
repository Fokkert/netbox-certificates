# Compatibility

Version 2.3.0 uses **NetBox 4.7.6 with Python 3.12 and 3.13** as its test target, including
installation, upgrades, schema checks, integration tests and browser review.
See [VALIDATION.md](VALIDATION.md) for results and limits.

NetBox 4.5.9/4.5.10 and 4.6.10 were verified for version 2.1.0. They are no longer
part of the test matrix for new releases. No new compatibility claim is made for
those versions by this release.

Existing 2.0.0/2.1.0/2.2.0 installations upgrade in place. The unrelated legacy
`netbox-certificates-plugin` distribution still requires the replacement procedure.

Background bulk API writes are disabled to prevent sensitive request bodies being
persisted in asynchronous jobs. GraphQL query names use `ncm_`; type names use `NCM`.
