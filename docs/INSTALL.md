# Install NetBox Certificates

Check the [supported versions](../README.md#compatibility-matrix) before installing. For an existing installation, follow the [upgrade guide](../UPGRADE.md) and reuse the existing encryption key.

For a new systemd installation, these commands assume NetBox lives in `/opt/netbox` and runs as `netbox`. Run each step on the server. If a command fails, resolve it before continuing.

### 1. Install the plugin

Add `netbox-certificates==2.8.1` to `/opt/netbox/local_requirements.txt` so the package survives NetBox upgrades. Then run

```bash
cd /opt/netbox
sudo venv/bin/python -m pip install netbox-certificates==2.8.1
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

Under **Admin → Permissions**, grant **Certificate → view_plugin** to the appropriate users or groups. Add **View** on the inventory types they need. **Private Key → download** gives access to key material when combined with View on that key. See the [role examples](PERMISSIONS.md).

## First certificate

1. Use **General → Import Objects** to upload a PEM certificate.
2. Open **Certificates** and check the validity bar, expiry date and issuer.
3. Run a health scan from **Overview**. Set up an [alert channel and rule](ALERTS.md) for expiration reminders.

## First checks

Check that both the web service and the RQ worker can read the same key. Confirm that an account with the base permission and Certificate View can see the imported record. A user without the base permission should have no plugin menu. Use a certificate from a test environment for the first import.

## Other deployments

For a container installation, pin the plugin in the requirements used to build your web and worker images. Mount the same protected key on both and change the path in the configuration example to the mount point. Apply migrations and collect static files in the new image before replacing the services. Keep secrets out of the image.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| The plugin cannot be imported | Run `sudo /opt/netbox/venv/bin/python -m pip show netbox-certificates`. Check the interpreter used by both services. |
| NetBox fails to start | Run the check command above. Check the version range, key file access and plugin configuration. |
| New styles are missing | Run collectstatic, check static file serving and reload the browser. |
| The menu is missing | Verify the base permission and sign in again. Grant View separately for each inventory type. |
| Scheduled operations do not run | Check `systemctl status netbox-rq` and the [scheduling controls](PREFERENCES.md#scheduling). |

Continue with the [operator guide](GUIDE.md).
