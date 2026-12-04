# Replace an existing installation with 2.0.0

The PyPI distribution is **netbox-certificates**; its Python/Django application is
**netbox_certificates**. Version 2.0 is a fresh inventory, not an in-place database
upgrade from either the legacy `netbox-certificates-plugin` or version 1.0 of this
repository. Do not use `--fake` or `--fake-initial` to bypass schema conflicts.

These examples assume a standard Linux installation at `/opt/netbox` and systemd
services named `netbox` and `netbox-rq`. Adapt paths for your installation. Run
management commands with your deployment's normal configuration and secrets loaded.
Docker installations must rebuild their image with the new package instead.

## 1. Export and back up before removing anything

While the old plugin works, export all inventory and required material. Metadata
exports alone do not contain private keys. Verify exports, back up the entire NetBox
PostgreSQL database, and retain the old encryption key securely. Test this replacement
on a restored copy first. Stop NetBox and workers before taking the final backup so
nothing changes during replacement:

```shell
sudo systemctl stop netbox netbox-rq
```

Pause external jobs/integrations that write to NetBox. Remove or update plugin-specific
queued/scheduled jobs, Event Rules, custom fields and scripts as appropriate; old
object IDs and plugin permissions must not be assumed to map to imported objects.

## 2. Retire the legacy schema with the OLD package still installed

This section applies to `netbox-certificates-plugin`, whose app is already named
`netbox_certificates`. Keep it enabled in configuration while undoing its migrations.
Inspect the plan first:

```shell
/opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py migrate netbox_certificates zero --plan
```

The next command **deletes the old plugin's tables and inventory**. Run it only after
verified exports and a restorable full database backup. If the plan includes another
plugin's migrations, review those dependencies before proceeding. If reversal fails,
stop and restore the backup; do not delete migration records or fake the new schema.

```shell
/opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py migrate netbox_certificates zero
```

Temporarily remove `netbox_certificates` from `PLUGINS` and its entry from
`PLUGINS_CONFIG`. Remove `netbox-certificates-plugin` from `local_requirements.txt`.
Uninstall the old distribution **before installing the new one** because they share
the same Python package directory:

```shell
sudo /opt/netbox/venv/bin/python -m pip uninstall netbox-certificates-plugin
/opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py remove_stale_contenttypes --include-stale-apps
```

The cleanup command is interactive. Review its dependency list and confirm only the
retired `netbox_certificates` app's content types; decline unrelated app cleanup.
It can remove related permissions and references, so preserve your backup. This
prevents old generic references being confused with new objects that reuse IDs.
Recreate/review permissions and any affected integrations after import.

If you installed this repository's **1.0.0**, export that inventory as well. While
1.0.0 is still installed and enabled, use the same plan/zero procedure with
`netbox_certificate_manager` instead; remove that app's configuration, uninstall
`netbox-certificates`, and clean its stale content types before installing 2.0.
If both plugins were installed, retire each one before continuing.

## 3. Install 2.0.0 and set the one configuration option

```shell
sudo /opt/netbox/venv/bin/python -m pip install netbox-certificates==2.0.0
```

Add `netbox-certificates==2.0.0` to `/opt/netbox/local_requirements.txt`. Generate a
Fernet key, or retain an existing securely backed-up valid key:

```shell
/opt/netbox/venv/bin/python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

In `/opt/netbox/netbox/netbox/configuration.py`, preserve other plugins and use:

```python
PLUGINS = [
    # Your other plugins...
    'netbox_certificates',
]
PLUGINS_CONFIG = {
    # Your other plugin configurations...
    'netbox_certificates': {
        'encryption_key': 'YOUR_FERNET_KEY',
    },
}
```

Protect the configuration file or read the key from your existing secret mechanism.
Only `encryption_key` is accepted: remove `netbox_url`, `monitoring`, `network_policy`
and `previous_encryption_keys` if present. No URL is required.

## 4. Create the new schema and start services

```shell
/opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py migrate
/opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py collectstatic --no-input
/opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py check
/opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py reindex
sudo systemctl restart netbox netbox-rq
sudo systemctl status netbox netbox-rq --no-pager
```

Visit `/plugins/certificates/`, import your exported data, and verify counts,
relationships and private-key downloads. Reassign `netbox_certificates` permissions
and update API clients to `/api/plugins/certificates/`.

Configure all operational settings under **Certificates > Settings**:

- **Health & Compliance:** monitoring master switch and per-check defaults.
- **Revocation Monitoring:** enable revocation, choose CRL/OCSP and intervals.
- **Service Monitoring / Background Processing:** enable checks and scan schedules.
- **Alerts & Notifications:** notification delivery and channels.
- **Cryptography & Security:** outbound network policy. To permit your internal
  endpoints, enter a policy such as `{"allowed_cidrs": ["10.20.30.0/24"]}` using
  your actual network. `{}` permits public destinations with built-in protections.

The NetBox RQ worker runs the plugin's scheduled jobs; there is no separate plugin
systemd service. Scheduled notifications omit absolute NetBox links; no configured
URL is needed. Retain the pre-replacement backup until import and operation are verified.

References: [NetBox plugin installation](https://netboxlabs.com/docs/netbox/plugins/installation/)
and [Django content-type cleanup](https://docs.djangoproject.com/en/5.2/ref/django-admin/#remove-stale-contenttypes).
