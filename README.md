# NetBox Certificates

Independent certificate inventory and monitoring for NetBox. Distribution:
`netbox-certificates`; application: `netbox_certificate_manager`.

**Development preview (1.0.0a1).** The implementation and acceptance checks are in
progress. See [VALIDATION.md](VALIDATION.md) and [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md)
before installing. A passing subset of tests does not certify the full product specification.

This project derives from [Fokkert/netbox-certificates-plugin](https://github.com/Fokkert/netbox-certificates-plugin)
v1.9.2 under Apache-2.0. Its package, tables, permissions, URLs, background jobs,
templates and assets use a separate namespace. No legacy data transfer is included.

## Features

- Certificates, encrypted private keys, CSRs, bundles, typed groups and services.
- Logical certificate authorities and optional CSR generation templates.
- Content-detected transactional imports and permission-controlled material exports.
- Stable bundle identities for distinct certificates sharing a private key.
- Requested contacts, lifecycle metadata, parsed X.509 extensions and local issuer relationships.
- Independent service URL checks, optional CRL/OCSP verification and read-only activity history.
- SMTP, webhook and Mattermost notifications; categorized settings and monitoring overrides.
- Fernet keyring rotation, secret-safe changelog snapshots and constrained outbound connections.

## Installation

Use a disposable NetBox environment while this preview is under development. The
target compatibility matrix is NetBox 4.5.9/4.5.10, 4.6.10 and 4.7.6. Verified
results, rather than target versions, are recorded in [COMPATIBILITY.md](COMPATIBILITY.md).

Install the checked-out project in NetBox's Python environment:

```shell
/opt/netbox/venv/bin/pip install /path/to/netbox-certificates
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
PLUGINS = ['netbox_certificate_manager']
PLUGINS_CONFIG = {
    'netbox_certificate_manager': {
        'encryption_key': os.environ['NETBOX_CERTIFICATES_KEY'],
        'previous_encryption_keys': [],
        'netbox_url': 'https://netbox.example.com',
        'network_policy': {
            'enabled': True,
            # Add only the internal networks this worker may contact.
            'allowed_cidrs': [],
            'denied_cidrs': [],
        },
        'monitoring': {
            'enabled': True,
            'notifications_enabled': True,
            'revocation_enabled': False,
        },
    },
}
```

```shell
/opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py migrate
/opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py collectstatic --no-input
/opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py check
```

Restart the NetBox web and RQ worker services. Visit `/plugins/certificates/`.
REST endpoints are under `/api/plugins/certificates/`. Assign permissions using
`netbox_certificate_manager.*`. Keep the encryption key backed up separately from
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
ranges need an administrator allowlist; link-local metadata endpoints are blocked.
Sensitive operations retain native permission, token and audit controls. See SECURITY.md.
