# Upgrade NetBox Certificates

Confirm the [compatibility matrix](README.md#compatibility-matrix) and back up the NetBox database, configuration and encryption key. Keep the same application name and key on every node.

## From 2.8.0 to 2.8.1

No new database migration or permission changes are required. Follow the [systemd procedure](#update-a-systemd-installation) below. Restart the web and RQ services so the worker registers **Certificate Alert Delivery**. The existing **Certificate Health and Alert Processing** job now handles status updates and health scans.

- Run a health scan after upgrading to close old findings for removed objects and service URLs. Review [service SNI settings](docs/SERVICES.md) for services with additional URLs. A saved SNI equal to the primary hostname now selects each URL's own hostname.
- Check the next scheduled alert evaluation and [revocation history](docs/LOGS.md). A long revocation run can create a continuation job. No extra cron task is required.
- Review the [permissions guide](docs/PERMISSIONS.md) for examples of scoped key access, imports and bundle exports.

## From 2.7.x to 2.8.x

Keep the existing encryption key. No data migration is needed from 2.7.1. Before upgrading, review these changes with operators and API clients.

- Use **Preview and validate** on transfers. New archives omit manifests, versions and assignments. Group and service imports preserve existing links. Scripts that read manifests, import organizational fields or consume import responses must switch to the [new transfer format](docs/API.md).
- Review **View** and **download** grants for each certificate, chain certificate, CSR and key inside exported bundles. Both UI and API enforce these permissions. A write-enabled token and appropriate object permissions allow delegated API private-key imports.
- Check **Alert Rules** and **Alert Channels** for existing defaults. The redundant settings screen is gone. Failed deliveries are tried again on subsequent eligible evaluations. Check broken destinations before starting workers.
- When revocation monitoring is enabled, all due records are eligible each run. Check worker capacity and responder load. Verify custom ports in Services and review the new monitoring counts in Overview.

## From versions before 2.7.0

- **Back up first.** Migration 0013 permanently removes original uploaded archives, import reports, filenames and file formats. It removes corresponding import fields from this plugin’s NetBox change snapshots while preserving the change events. It also replaces the PFX link origin with Automatic. Parsed certificates, CSRs and encrypted keys remain available. The migration cannot be reversed. Restore the backup to roll back.
- **Review affected rules.** Record the scope of any rules filtered by service, group, object type, tag name or owner ID. The upgrade pauses these rules to avoid sending unexpected notifications. It converts category filters to explicit conditions and pauses rules without any matching conditions. Check the destinations and conditions before enabling a paused rule. It will apply to all matching findings.
- **Check the dashboard.** Each Certificate Expiration widget starts with a 30-day window. Edit the widget to set another threshold. The global warning window continues to control the overview and scanner.
- **Check saved table preferences.** Fresh layouts use the new column order. Existing selections still apply where the columns are available. Reset a table’s column configuration to use the new defaults.

## Upgrading from versions before 2.6.0

- Assign **Certificate → view_plugin** to each group that needs plugin access. Existing object grants still control which records members see. Superusers have access automatically.
- Review existing **Private Key → download** grants before restarting. They now allow key export for visible keys, including keys inside bundles. Grant **use** separately for CSR signing.
- The default scan covers essential findings. To keep scanning for chain, CSR, policy, duplicate and reuse issues, enable **Run extended checks** in **Settings → Monitoring & expiration**. Check existing rules for conditions marked extended.

## Update a systemd installation

Update the package entry in `/opt/netbox/local_requirements.txt` to `netbox-certificates==2.8.1`. Schedule a maintenance window and stop both services before updating the virtual environment.

```bash
sudo systemctl stop netbox netbox-rq
sudo /opt/netbox/venv/bin/python -m pip install --upgrade netbox-certificates==2.8.1
```

Run the following commands in order. Stop on any error and correct it before starting the services.

```bash
sudo -u netbox /opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py migrate --no-input
sudo /opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py collectstatic --no-input
sudo -u netbox /opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py check
sudo systemctl start netbox netbox-rq
sudo systemctl is-active netbox netbox-rq
```

## Check the upgrade

As a superuser, [assign the base permission](docs/PERMISSIONS.md) and check that a user without it has no SSL Certificates menu. With a reader account, verify access to **SSL Certificates → Overview** and inspect the existing inventory. Review the warning window under **Administration → Settings → Monitoring & expiration**. Saved thresholds and per-certificate schedules remain in effect. Validate a notification with a controlled recipient before enabling scheduled delivery.

An in-place upgrade uses Django migrations. Do not clear migration records or reimport the inventory. For a container deployment, pin the same package in the image build, rebuild the web and worker images, run migrations and collect static files using that image, and recreate both services with the existing configuration and key.

For recovery, restore a consistent database, package, configuration and key from the same backup set.
