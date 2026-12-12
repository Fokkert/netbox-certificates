# Publishing a release

See [PUBLISHING.md](PUBLISHING.md) for the authoritative release process.
A **published GitHub release** triggers `publish.yml`; pushing a tag alone does not publish.
CI tests NetBox 4.7.6 on Python 3.12 and 3.13 before the PyPI job runs.

The repository uses PyPI Trusted Publishing with the `pypi` GitHub environment.
Never add API tokens to the repository. Do not mark the readiness gate complete
until acceptance testing is finished. Published versions are immutable.
