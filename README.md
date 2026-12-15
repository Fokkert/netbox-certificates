# NetBox Certificates

SSL/TLS certificate lifecycle management, deployment monitoring and expiration alerts for NetBox.

[Installation](#installation) · [Configuration](#configuration) · [Administration](#administration) · [API](docs/API.md) · [Security](SECURITY.md)

## Compatibility matrix

| Plugin | NetBox version range | Python |
| --- | --- | --- |
| 2.5.1 | 4.5.9 through 4.7.6 | 3.12 or 3.13, subject to the installed NetBox version |

The plugin uses the NetBox database and RQ worker. See [compatibility](COMPATIBILITY.md) for installation limits and data interchange requirements.

## Features

- **Inventory** — X.509 certificates, certificate authorities, templates, CSRs, private keys, bundles and service assignments.
- **Certificate operations** — material import and export, CSR generation, issuer relationships and key matching.
- **Monitoring** — expiration, certificate requirements, revocation status and live TLS endpoint comparisons.
- **Notifications** — rules for specific findings, scoped delivery and recovery notifications.

Private key storage is optional for certificate inventory and monitoring.

<img width="1161" height="1211" alt="image" src="https://github.com/user-attachments/assets/92e02f22-c6c5-4041-b508-ab19b13c942f" />

## Installation

The following procedure assumes a systemd installation under `/opt/netbox` with the standard NetBox virtual environment. Run management commands as the NetBox service user unless elevated privileges are indicated. For an existing installation, use the [upgrade procedure](UPGRADE.md).

### 1. Install the package

Add the following line to `/opt/netbox/local_requirements.txt` so NetBox includes the package when rebuilding the virtual environment.

```text
netbox-certificates==2.5.1
```

```bash
sudo /opt/netbox/venv/bin/python -m pip install netbox-certificates==2.5.1
```

### 2. Create the encryption key

For a new installation, generate one Fernet key and store it in a protected file outside the NetBox installation directory. The following command creates the file exclusively and fails if it exists. Substitute the actual service account if it differs from `netbox`.

```bash
sudo -u netbox /opt/netbox/venv/bin/python - <<'PY'
import os
from cryptography.fernet import Fernet

path = "/home/netbox/.netbox-certificates.key"
with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as key:
    key.write(Fernet.generate_key())
PY
```

Back up the key separately from the database. All NetBox web processes, workers and management commands must have access to the same key. For a distributed installation, provision the same secret on every node.

### 3. Configure NetBox

In `/opt/netbox/netbox/netbox/configuration.py`, add the following entries after the existing `PLUGINS` and `PLUGINS_CONFIG` definitions. If the definitions are absent, initialize them with `PLUGINS = []` and `PLUGINS_CONFIG = {}` first. Preserve all other plugins.

```python
from pathlib import Path

PLUGINS += ["netbox_certificates"]
PLUGINS_CONFIG["netbox_certificates"] = {
    "encryption_key": Path("/home/netbox/.netbox-certificates.key").read_text().strip(),
}
```

### 4. Apply migrations and start the services

Run each command after the preceding command succeeds. The static file collection step requires access to the NetBox static source and destination directories.

```bash
/opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py migrate --no-input
sudo /opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py collectstatic --no-input
/opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py check
sudo systemctl restart netbox netbox-rq
sudo systemctl is-active netbox netbox-rq
```

Verify that both services report `active` and **SSL Certificates** appears in the NetBox navigation for an authorized user. The plugin runs within NetBox and its worker.

<img width="229" height="466" alt="image" src="https://github.com/user-attachments/assets/8acbbfb7-5450-41dd-836f-8a803a8e5f32" />


## Configuration

`encryption_key` is the only plugin configuration parameter. Operational settings are managed under **SSL Certificates → Administration → Settings**.

| Settings page | Scope |
| --- | --- |
| Overview, imports & CSRs | Overview display, import defaults and CSR key size |
| Monitoring & expiration | Health checks, service comparisons, certificate requirements and the 30-day default warning window |
| Revocation checks | CRL and OCSP methods, scope and interval |
| Notifications & schedules | Delivery, default rule, scan frequency and record retention |

## Administration

Import certificate material under **General → Import Objects**. Assign certificates or bundles to services to establish deployment coverage. Configure a notification channel and assign it to an alert rule for the relevant findings.

| Reference | Documentation |
| --- | --- |
| Inventory | [Data model](docs/MODELS.md) · [Services](docs/SERVICES.md) · [Bulk operations](docs/BULK_OPERATIONS.md) |
| Data transfer | [Imports](docs/IMPORTS.md) · [Exports](docs/EXPORTS.md) · [Backup and restore](docs/BACKUPS.md) |
| Monitoring | [Settings](docs/PREFERENCES.md) · [Health findings](docs/HEALTH-AND-VALIDITY.md) · [Alert rules](docs/ALERTS.md) |
| Access and integration | [Permissions](docs/PERMISSIONS.md) · [REST and GraphQL](docs/API.md) · [Contributing](CONTRIBUTING.md) |

## Security

Restrict private key use, material downloads and outbound connections to authorized operators. The plugin encrypts private key material and delivery secrets using Fernet. Loss of the encryption key prevents decryption. Review the [security guidance](SECURITY.md) before enabling these operations.

## AI Disclosure

This plugin was created using AI under the maintainer’s direction. It is provided **as is, without warranty**. To the extent permitted by law and the [Apache-2.0 license](LICENSE), the maintainer and contributors accept no responsibility for losses or damage arising from its use. You are responsible for evaluating the code, managing deployment and protecting your data.

See the [full disclosure](AI_ASSISTANCE.md) and [attribution notices](NOTICE).
