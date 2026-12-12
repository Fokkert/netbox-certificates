# Automated PyPI publishing

GitHub repository: `Fokkert/netbox-certificates`.
PyPI project: `netbox-certificates`.
Workflow: **publish.yml**. GitHub environment: **pypi**.

## Publisher configuration

The published project uses GitHub Trusted Publishing. For routine releases, skip to [Release](#release). To review the binding, open the project’s publishing settings on PyPI and compare the GitHub values below.

### Initial setup for a new project

Sign in to [PyPI publishing settings](https://pypi.org/manage/account/publishing/)
with the account that should own the new package. Add a **pending GitHub publisher**:

| Field | Exact value |
|---|---|
| PyPI project name | `netbox-certificates` |
| Owner | `Fokkert` |
| Repository | `netbox-certificates` |
| Workflow filename | `publish.yml` |
| Environment | `pypi` |

The account needs PyPI two-factor authentication. No PyPI API token is needed in
GitHub secrets or chat. A pending publisher does not reserve the project name.
Official instructions: https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/

## Release

Finish the acceptance checklist and all CI jobs; update `release-readiness.json`
only when its criteria are met. Set the same version in `pyproject.toml`,
`netbox_certificates/version.py`, and `netbox-plugin.yaml`. Commit and push.
Create a GitHub release for `v<version>` (for example `v1.0.0`).
The publishing workflow reruns the matrix, verifies the version/readiness gate,
builds and checks wheel/sdist, and authenticates to PyPI using GitHub OIDC.
The `pypi` environment limits the identity accepted by the pending publisher.
Do not add an ordinary long-lived PyPI token as a workaround for OIDC failures.
