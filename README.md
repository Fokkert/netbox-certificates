# NetBox Certificates

Independent certificate inventory and monitoring for NetBox. Distribution:
`netbox-certificates`; application: `netbox_certificates`.

Version 2.3.0 is tested on NetBox 4.7.6. See [VALIDATION.md](VALIDATION.md) for test evidence and
[COMPATIBILITY.md](COMPATIBILITY.md) for supported versions.

This project derives from [Fokkert/netbox-certificates-plugin](https://github.com/Fokkert/netbox-certificates-plugin)
v1.9.2 under Apache-2.0. Version 2.0 uses the requested `netbox_certificates`
application name. It replaces the legacy plugin and cannot be installed alongside it.
No automatic data transfer is included. **Users of the legacy `netbox-certificates-plugin` distribution must follow
[the replacement guide](docs/REPLACEMENT.md) before installing.** Existing 2.0.0
users can upgrade to 2.3.0 in place; keep the same encryption key and database.

## Features

- Certificates, encrypted private keys, CSRs, bundles, typed groups and services.
- Logical certificate authorities and optional CSR generation templates.
- Content-detected transactional imports and permission-controlled material exports.
- Stable bundle identities for distinct certificates sharing a private key.
- Requester contacts, lifecycle metadata, parsed X.509 extensions and local issuer relationships.
- Independent service URL checks, optional CRL/OCSP verification and read-only activity history.
- SMTP, webhook and Mattermost channels with destination-specific forms.
- Unified Logs for findings, checks, key access and delivery diagnostics, including test sends.
- Theme-aware settings and Overview, public certificate/CSR PEM on detail pages.
- Black-and-green HTML emails with object IDs and readable timestamps.
- Fernet keyring rotation, secret-safe changelog snapshots and constrained outbound connections.

## Installation

Install on a supported NetBox version listed in [COMPATIBILITY.md](COMPATIBILITY.md).

Install the published release in NetBox's Python environment:

```shell
/opt/netbox/venv/bin/pip install netbox-certificates==2.3.0
```

Add the distribution to NetBox's `local_requirements.txt` for deployed releases.
Generate a Fernet key in a protected terminal and store it in your deployment's
secret system. Do not put its output in tickets or Git:

```shell
/opt/netbox/venv/bin/python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

NetBox `configuration.py`:

```python
import os
PLUGINS = ['netbox_certificates']  # Preserve your other plugins.
PLUGINS_CONFIG = {
    'netbox_certificates': {
        'encryption_key': os.environ['NETBOX_CERTIFICATES_KEY'],
    },
}
```

The encryption key is the only supported plugin configuration option. Ensure the
same key is available to management commands, NetBox and the RQ worker. No NetBox
URL setting is required. Configure monitoring, revocation, notifications and outbound
delivery under **SSL Certificates > Settings**. Settings areas are clickable cards
with explanations and fixed-choice controls. Internal endpoints work without an
allowlist; configurable network policy has been removed.
Notifications generated outside a web request omit absolute NetBox links.


```shell
/opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py migrate
/opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py collectstatic --no-input
/opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py check
```

Restart the NetBox web and RQ worker services. Visit `/plugins/certificates/`.
REST endpoints are under `/api/plugins/certificates/`. Assign permissions using
`netbox_certificates.*`. Keep the encryption key backed up separately from
database backups. Revocation remains off until the protected master switch and
the corresponding CRL/OCSP defaults or object overrides permit it.

## Development and releases

See [CONTRIBUTING.md](CONTRIBUTING.md) for the disposable PostgreSQL/Redis test
environment and [docs/PUBLISHING.md](docs/PUBLISHING.md) for tokenless PyPI publishing.
GitHub releases invoke the full CI matrix before publishing. The readiness gate
blocks publishing until the specification acceptance work is complete.

Normal schema migrations belong to this independent application. Moving legacy
production data or retiring the old installation is a separate operational task.
See [SECURITY.md](SECURITY.md), [docs/PERMISSIONS.md](docs/PERMISSIONS.md) and the
retained [import](docs/IMPORTS.md)/[export](docs/EXPORTS.md) behavior documentation.

## Services

Services retain explicit certificate, key, CSR and bundle assignments. Live checks
compare the presented SHA-256 leaf fingerprint with configured certificates;
this is separate from trust and hostname validation. Additional URLs are checked
only when the service explicitly enables expanded coverage.

## Health findings

Persistent findings retain acknowledgements, ignored state, detection times and
recovery history. Revocation checks distinguish unknown, unavailable and revoked
results. A failed check is not proof of recovery.

## Security

Private keys and notification credentials are encrypted with Fernet. Network
connections validate every DNS answer and connect to a validated IP. Internal
ranges work without an allowlist; link-local metadata endpoints are blocked.
Sensitive operations retain native permission, token and audit controls. See SECURITY.md.
