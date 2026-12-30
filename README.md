# NetBox Certificates

SSL/TLS certificate lifecycle management, deployment monitoring and expiration alerts for NetBox.

[Installation](#installation) · [Configuration](#configuration) · [Administration](#administration) · [API](docs/API.md) · [Security](SECURITY.md)

## Compatibility matrix

| Plugin | NetBox version range | Python |
| --- | --- | --- |
| 2.6.0 | 4.5.9 through 4.7.6 | 3.12 or 3.13, subject to the installed NetBox version |

The plugin uses the NetBox database and RQ worker. See [compatibility](COMPATIBILITY.md) for installation limits and data interchange requirements.

## Features

- **Inventory** — X.509 certificates, certificate authorities, templates, CSRs, private keys, bundles and service assignments.
- **Certificate operations** — material import and export, CSR generation, issuer relationships and key matching.
- **Monitoring** — expiration, certificate requirements, revocation status and live TLS endpoint comparisons.
- **Notifications** — rules for specific findings, scoped delivery and recovery notifications.

Private key storage is optional for certificate inventory and monitoring.

## Installation

**Already installed?** Follow the [upgrade guide](UPGRADE.md) to keep your existing encryption key and assign the new permissions.

For a new systemd installation, these commands assume NetBox lives in `/opt/netbox` and runs as `netbox`. Run each step on the server. If a command fails, resolve it before continuing.

### 1. Install the plugin

Add `netbox-certificates==2.6.0` to `/opt/netbox/local_requirements.txt` so the package survives NetBox upgrades. Then run

```bash
cd /opt/netbox
sudo venv/bin/python -m pip install netbox-certificates==2.6.0
```

### 2. Create the encryption key once

The following command creates a private file in `/etc`. It stops if the file already exists. Back it up separately and use the same key for every web and worker process.

```bash
sudo venv/bin/python - <<'PY'
import os
import pwd
from cryptography.fernet import Fernet

account = pwd.getpwnam("netbox")
os.umask(0o077)
with open("/etc/netbox-certificates.key", "xb") as key:
    key.write(Fernet.generate_key())
os.chown(key.name, account.pw_uid, account.pw_gid)
PY
```

### 3. Enable the plugin

Edit `/opt/netbox/netbox/netbox/configuration.py`. Add the following after any existing plugin settings. If the file has no plugin settings, first add `PLUGINS = []` and `PLUGINS_CONFIG = {}`.

```python
from pathlib import Path

PLUGINS += ["netbox_certificates"]
PLUGINS_CONFIG["netbox_certificates"] = {
    "encryption_key": Path("/etc/netbox-certificates.key").read_text().strip(),
}
```

### 4. Apply and verify

From `/opt/netbox`, run

```bash
sudo -u netbox venv/bin/python netbox/manage.py migrate --no-input
sudo venv/bin/python netbox/manage.py collectstatic --no-input
sudo -u netbox venv/bin/python netbox/manage.py check
sudo systemctl restart netbox netbox-rq
sudo systemctl is-active netbox netbox-rq
```

Both services should report `active`. Sign in as a superuser and open **SSL Certificates → Overview**.

### 5. Give your team access

Under **Admin → Permissions**, grant **Certificate → view_plugin** to the appropriate users or groups. Add **View** on the inventory types they need. **Private Key → download** gives access to key material when combined with View on that key. See the [role examples](docs/PERMISSIONS.md).

## First certificate

1. Use **General → Import Objects** to upload a PEM certificate.
2. Open **Certificates** and check the validity bar, expiry date and issuer.
3. Run a health scan from **Overview**. Set up an [alert channel and rule](docs/ALERTS.md) for expiration reminders.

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
