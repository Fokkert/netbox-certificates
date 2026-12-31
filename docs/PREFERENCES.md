# Settings and per-object preferences

Superusers configure global settings under **SSL Certificates → Administration → Settings**. Only the encryption key is supplied in NetBox configuration.

| Page | Controls |
| --- | --- |
| Overview, imports & CSRs | List sizes, display options, chain import and default RSA size |
| Monitoring & expiration | Core scans, optional extended checks, live comparisons and warning window |
| Revocation checks | Enablement, certificate scope, CRL and OCSP strategy, and check interval |
| Notifications & schedules | Global delivery, scheduled scans, evaluation intervals and history retention |

The landing page summarizes the saved defaults and scheduled intervals. The background job panel shows configuration. Check the worker and [recent logs](LOGS.md) to confirm that jobs ran.

Open a category, review the fields and select **Save settings** before switching pages. **Cancel** returns to the settings list. Saving a category leaves other categories intact. **Settings history** lists changes to global settings.

## Overview, imports and CSRs

- **Overview** controls the expiration panel, how many certificates it lists and whether the service assignment summary appears. The list size limits results after the warning window has been applied.
- **Health findings log** controls evidence visibility in the list and the page size. Open an individual finding to inspect its details.
- **Imports and new requests** controls whether chain import starts selected and the default size of a newly generated RSA key. You can change these choices while importing or generating a CSR. The initial RSA default is 3072 bits.

## Monitoring and expiration

Enable health checks to allow the scanner to evaluate inventory. The global switch takes precedence over per-object settings. Live service comparisons also require **Enable live service certificate checks** here and a [configured service](SERVICES.md) with live checks enabled.

### Choose the right time setting

| Goal | Where to change it | Effect |
| --- | --- | --- |
| List renewals on the main NetBox dashboard | Edit the Certificate Expiration widget → Days remaining | Each widget lists certificates with less than the configured time left. |
| Adjust Overview and upcoming expiration findings | Monitoring & expiration → Expiration warning window | Enter 30 to 3650 days. The initial value is 30. |
| Start reminders earlier for one certificate | Edit the certificate → Alert Trigger and Trigger Unit | A trigger earlier than the global window can create a finding when it becomes due. |
| Run the scanner more often | Notifications & schedules → Scheduled health scans | Changes how frequently inventory is evaluated. |
| Repeat a reminder while the issue persists | Edit the alert rule → Delivery timing | Cooldown and repeat settings apply to that rule. |

For example, set the widget to 60 days and the global window to 30 days. A certificate with 45 days left appears on that widget. An individual trigger of 14 days makes the expiration notification eligible later, subject to the rule and delivery settings.

### Default checks and alerts

Expand **Default checks and alerts**. **Run** controls whether an inherited check evaluates an object. **Alert** makes its findings eligible for notifications. An enabled rule, channel and global delivery switch are also required. To track a condition without routine reminders, leave Run selected and clear Alert.

Enable **Run extended checks** to add chain, reuse, CSR, duplicate, completeness and policy checks. Expand **Extended requirements** to configure minimum RSA size, required SANs, wildcard handling, key reuse and maximum lifetime. Leave maximum lifetime blank for no limit. These rules flag existing material without changing it. See [certificate requirements](POLICIES.md).

## Revocation checks

1. Enable health checks and revocation checks. Choose **All**, **Valid** or **In use** according to the inventory that should be checked. In use follows the lifecycle field.
2. Set the method order. CRL uses an issuer’s revocation list. OCSP queries a responder. A preferred method can fall back to the other enabled method.
3. In **Default methods and alerts**, choose which methods run and which can notify. Both methods start off by default. Enabling the global switch alone leaves the method choices unchanged.
4. Set the minimum interval in hours. The initial interval is 24 hours. Check **Logs → Service & revocation checks** after an eligible check runs. Review the result and reason before interpreting a failure.

## Notifications and schedules

Manage destinations on **Alert Channels** and conditions on **Alert Rules**. Settings controls global notification scheduling and retention.

The global notification switch controls automated delivery. Alert evaluation uses stored findings. Scheduling scans and evaluating alerts have independent intervals. Keep both enabled for automatic monitoring based on fresh results.

Set separate retention periods for service and revocation history. Both start at 90 days. Enter 0 to keep all records for that history. Reducing a period can remove older records during cleanup. Export any evidence you need to keep before reducing retention.

## Override a default

Save a certificate, private key, CSR, bundle or service first. Open **Monitoring** to control which checks run. Open **Notifications** to control which findings are eligible for delivery. Only applicable checks appear. Viewing these settings requires access to the object. Editing also requires change permission.

- **Inherit** follows future changes to the global default.
- **Enabled** or **Disabled** sets a preference for this object.
- **Effective setting** reflects applicable master switches. A disabled master switch takes precedence.
- **Reset to inherit** affects only the current tab.

For example, to keep tracking a staging certificate without sending expiry reminders, leave expiration monitoring enabled and disable expiration on its Notifications tab. To resume the organization’s policy, set that row to Inherit.

## Scheduling

Keep `netbox-rq` running. The worker checks which operations are due every five minutes. By default health scans and alert evaluation each run every 15 minutes. A manual scan does not reset the schedule. Health scans and alert delivery run as separate jobs. A failed scan leaves its successful-run timestamp unchanged. The delivery job can still process existing findings. With a single worker, queued jobs wait for the current task to finish.

## Preferences API

`GET`, `PATCH`, and `PUT` use `/api/plugins/certificates/preferences/`. PATCH and PUT update supplied fields, preserving omitted settings, and require a superuser with a write-enabled NetBox API token. Invalid intervals/key sizes/ranges return HTTP 400. Timestamps are read-only. See [API](API.md).

Use `alert-settings/` for the global `service_checks_enabled` switch. The corresponding UI control is under **Settings → Monitoring & expiration**.
