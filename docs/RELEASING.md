# Publishing a release

See [PUBLISHING.md](PUBLISHING.md) for the authoritative release process.
A **published GitHub release** triggers `publish.yml`; pushing a tag alone does not publish.
CI tests all supported NetBox versions before the guarded PyPI job runs.

The repository uses PyPI Trusted Publishing with the `pypi` GitHub environment.
Never add API tokens to the repository. Do not mark the readiness gate complete
until acceptance testing is finished. Published versions are immutable.
