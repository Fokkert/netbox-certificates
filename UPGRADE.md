# Upgrade NetBox Certificates

Confirm the [compatibility matrix](README.md#compatibility-matrix) and back up the NetBox database, configuration and encryption key. Keep the same application name and key on every node.

## From 2.7.0 to 2.7.1

This update adds no database migrations or configuration keys. Keep your existing encryption key and settings. Collect static files so the settings layout and X.509 table use the new styles. Readers now see remaining days inside the bar. The fill and color still use the fraction of the validity period left.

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

Update the package entry in `/opt/netbox/local_requirements.txt` to `netbox-certificates==2.7.1`. Schedule a maintenance window and stop both services before updating the virtual environment.

```bash
sudo systemctl stop netbox netbox-rq
sudo /opt/netbox/venv/bin/python -m pip install --upgrade netbox-certificates==2.7.1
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
