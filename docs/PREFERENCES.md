# Settings and per-object preferences

Superusers manage global defaults in **SSL Certificates → Administration → Settings**. The NetBox configuration file only needs the encryption key.

| Settings area | Use it to |
| --- | --- |
| Display & imports | Set import defaults, display options and list sizes. |
| Certificate expiration | Choose how far ahead scans flag certificates for renewal. Each certificate has a separate alert trigger. |
| CSR generation | Choose the default RSA key size for newly generated requests. |
| Certificate health | Turn monitoring on or off, set policy thresholds and choose the default checks and notifications. |
| Service checks | Allow [live endpoint comparisons](SERVICES.md) for opted-in services. |
| Revocation checks | Choose CRL or OCSP checks, their scope and how often they run. |
| Notifications | Enable delivery, configure the default destinations or manage [channels and rules](ALERTS.md). |
| Schedules & history | Set scan and alert intervals and retention for service and revocation results. |

## Override a default

Save a certificate, private key, CSR, bundle or service first. Open **Monitoring** to control which checks run. Open **Notifications** to control which findings are eligible for delivery. Only applicable checks appear. Viewing these settings requires access to the object. Editing also requires change permission.

- **Inherit** follows future changes to the global default.
- **Enabled** or **Disabled** sets a preference for this object.
- **Effective setting** reflects applicable master switches. A disabled master switch takes precedence.
- **Reset to inherit** affects only the current tab.

For example, to keep tracking a staging certificate without sending expiry reminders, leave expiration monitoring enabled and disable expiration on its Notifications tab. To resume the organization’s policy, set that row to Inherit.

## Scheduling

Keep `netbox-rq` running. The worker checks which operations are due every five minutes. By default health scans and alert evaluation each run every 15 minutes. A manual scan does not reset the schedule. A failed scan does not advance its successful-run timestamp.

## Preferences API

`GET`, `PATCH`, and `PUT` use `/api/plugins/certificates/preferences/`. PATCH and PUT update supplied fields, preserving omitted settings, and require a superuser with a write-enabled NetBox API token. Invalid intervals/key sizes/ranges return HTTP 400. Timestamps are read-only. See [API](API.md).

Use `alert-settings/` for the global `service_checks_enabled` switch. The corresponding UI control is under **Settings → Service checks**.
