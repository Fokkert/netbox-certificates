# Upgrade NetBox Certificates

Confirm the [compatibility matrix](README.md#compatibility-matrix) and back up the NetBox database, configuration and encryption key. Test the upgrade on a copy of the deployment. Keep the same application name and key on every node.

Update the package entry in `/opt/netbox/local_requirements.txt` to `netbox-certificates==2.5.0`. Schedule a maintenance window and stop both services before updating the virtual environment.

```bash
sudo systemctl stop netbox netbox-rq
sudo /opt/netbox/venv/bin/python -m pip install --upgrade netbox-certificates==2.5.0
```

Run the following commands in order. Stop on any error and correct it before starting the services.

```bash
/opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py migrate --no-input
sudo /opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py collectstatic --no-input
/opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py check
sudo systemctl start netbox netbox-rq
sudo systemctl is-active netbox netbox-rq
```

Verify access to **SSL Certificates → Overview** and inspect the existing inventory. Review the warning window under **Administration → Settings → Monitoring & expiration**. Saved thresholds and per-certificate schedules remain in effect. Validate a notification with a controlled recipient before enabling scheduled delivery.

An in-place upgrade uses Django migrations. Do not clear migration records or reimport the inventory. For recovery, restore a consistent database, package, configuration and key from the same backup set.
