# Installation and upgrades

These steps assume a systemd deployment under `/opt/netbox`. Run management commands as the NetBox account with the same configuration and secrets as the services. For containers, install the pinned package in the image and redeploy both the web and worker containers.

## Choose the installation path

- **New installation** — follow all steps and generate a new Fernet key.
- **Existing 2.x installation** — preserve the database, plugin configuration and encryption key. Skip key generation. The upgrade from 2.3.0 to 2.4.0 has no schema changes.
- **Legacy distribution** — if `pip show netbox-certificates-plugin` reports an installed package, use the [replacement procedure](docs/REPLACEMENT.md) first. Installing both distributions together can overwrite shared Python files.

## Install the package

Back up PostgreSQL, the active configuration and the existing encryption key. Record the installed version with `/opt/netbox/venv/bin/python -m pip show netbox-certificates`. Plan a maintenance window, then stop both services.

```sh
sudo systemctl stop netbox netbox-rq
sudo /opt/netbox/venv/bin/python -m pip install --upgrade netbox-certificates==2.4.0
```

Add or update the single `netbox-certificates==2.4.0` entry in `/opt/netbox/local_requirements.txt` so NetBox upgrades reinstall the plugin.

## Configure a new installation

Generate a key once in a protected terminal. Store it in your secret manager. Make it available as `NETBOX_CERTIFICATES_KEY` to the web service, RQ workers and management commands.

```sh
/opt/netbox/venv/bin/python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Merge the following into `/opt/netbox/netbox/netbox/configuration.py`. Keep all existing plugin entries. If your configuration already defines `PLUGINS` and `PLUGINS_CONFIG`, add just the new list item and dictionary entry.

```python
import os

PLUGINS = ["netbox_certificates"]
PLUGINS_CONFIG = {
    "netbox_certificates": {
        "encryption_key": os.environ["NETBOX_CERTIFICATES_KEY"],
    },
}
```

Store the key separately from database backups. Replacing the key without rotating the encrypted data makes existing private material and channel secrets unreadable. Use **SSL Certificates → Administration → Settings** for monitoring, schedules and delivery.

## Start and verify

Proceed only when each command succeeds. Run static collection with an account that can write to the NetBox static directory.

```sh
/opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py migrate --no-input
/opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py collectstatic --no-input
/opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py check
sudo systemctl start netbox netbox-rq
sudo systemctl is-active netbox netbox-rq
```

Refresh the browser and verify the installed version under **Plugins**. Check a certificate’s public details, open **Journal** and **Changelog**, run a health scan and send a test to an approved destination. Verify the delivery result under **Administration → Logs**. NetBox runs the plugin through its normal web and worker services.

## If an upgrade fails

Keep the services stopped while diagnosing startup or migration errors. Verify package versions, settings and key availability in the same environment used by the services. For a 2.4.0 rollback to 2.3.0, reinstall the previous pin, restore its requirements entry, recollect static assets and run `manage.py check` before restarting. If an earlier upgrade changed the schema, use the matching database backup and configuration. Do not remove plugin tables or reset migrations during a 2.x upgrade.

## API and URL changes

The new UI prefix is `/plugins/certificates/`; REST uses
`/api/plugins/certificates/`. Historical `/inventory/`, `/vault/` and
`object-links/` interfaces are not compatibility aliases in this independent app.
Logical CAs use `certificate-authorities/`; CA certificate material remains in
`certificates/?is_ca=true` and the explicit CA import/export actions.
All permission codenames use the `netbox_certificates` application label.
