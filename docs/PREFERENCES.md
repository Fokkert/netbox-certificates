# Settings and per-object preferences

Superusers configure global settings under **SSL Certificates → Administration → Settings**. Only the encryption key is supplied in NetBox configuration.

| Page | Controls |
| --- | --- |
| Overview, imports & CSRs | List sizes, display options, chain import and default RSA size |
| Monitoring & expiration | Core scans, optional extended checks, live comparisons and warning window |
| Revocation checks | Enablement, certificate scope, CRL and OCSP strategy, and check interval |
| Notifications & schedules | Delivery, default alert rule, channels, rules, scheduled scans and history retention |

The warning window applies to the Overview, expiration summary and health scans. Set **Days remaining** separately on each Certificate Expiration dashboard widget. The individual certificate trigger also controls when delivery is due. The starting value for both is 30 days. A saved value takes precedence.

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

Use `alert-settings/` for the global `service_checks_enabled` switch. The corresponding UI control is under **Settings → Monitoring & expiration**.
