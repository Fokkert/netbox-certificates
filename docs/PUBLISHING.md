# Package publication

A published [GitHub release](https://github.com/Fokkert/netbox-certificates/releases) triggers the [publishing workflow](../.github/workflows/publish.yml). PyPI Trusted Publishing uses the following binding.

| Field | Value |
| --- | --- |
| PyPI project | `netbox-certificates` |
| GitHub owner | `Fokkert` |
| Repository | `netbox-certificates` |
| Workflow | `publish.yml` |
| GitHub environment | `pypi` |

1. Set the same version in `pyproject.toml`, `netbox_certificates/version.py` and `netbox-plugin.yaml`. Update the version references in the installation and upgrade guides.
2. Push the release commit to `main`. Publish a GitHub release for that commit with the tag `v<version>`.
3. The workflow checks the tag against the distribution version, builds the wheel and source archive and publishes them to [PyPI](https://pypi.org/project/netbox-certificates/) using GitHub’s OIDC identity.

Keep the environment name and workflow filename aligned with the PyPI publisher configuration. Each release requires a unique version.
