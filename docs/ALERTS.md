# Alert delivery

A health scan creates or updates findings. An alert rule selects findings and sends them through one or more channels. A channel describes a single destination. Several rules can share it.

## Configure delivery

1. Open **Administration → Alert Channels**. Select a destination type, enter its connection details and save the channel.
2. Open **Administration → Alert Rules**. Select the conditions and channels, set delivery timing and enable the rule.
3. Under **Settings → Notifications & schedules**, review enabled rules and turn on notifications. Keep the NetBox RQ worker running.
4. Review delivery status under **Administration → Logs → Alert deliveries & key access**. A delivered status means the destination accepted the request. Mailbox receipt depends on downstream mail routing.

Create rules on **Alert Rules** and destinations on **Alert Channels**. Check for overlapping rules before enabling delivery.

## Rule conditions

Select one or more exact findings under **Send an alert for**. A rule matches any selected condition. Conditions determine the applicable object types automatically. Conditions marked extended require [extended checks](HEALTH-AND-VALIDITY.md). Leave the name blank to use the condition names. Severity and finding status can further restrict delivery. The NetBox owner and tags describe the rule itself. They do not select which objects trigger it.

When upgrading to 2.7.0, [review paused rules](../UPGRADE.md) before enabling them. Service, group, object type, tag and owner filters have been removed.

| Condition | Code | Trigger |
| --- | --- | --- |
| Expiring Certificate | `CERT_EXPIRING` | The certificate is still valid and its alert trigger is due. An early trigger can precede the global warning window. |
| Expired Certificate | `CERT_EXPIRED` | The certificate has passed its expiration date and delivery is due. |
| Partial Bundle | `BUNDLE_INCOMPLETE` | The bundle contains fewer than two of the three primary components (certificate, key and CSR). |

Expiration conditions are selected by default. Partial Bundle requires extended scans and explicit selection. Enabled rules need at least one enabled channel. For separate recipients or different schedules, create one rule per condition. Review overlapping rules before enabling delivery.

## Example expiration reminder

Create a Mattermost channel using the HTTPS server base URL, channel ID and bot token. Use **Test** to send a neutral message without mentions. Create a rule with **Expiring Certificate** and **Expired Certificate**, select that channel and set repeat to `1440` minutes for daily reminders. Use `0` for one delivery per occurrence. Cooldown sets a minimum between reminders. Enable recovery to send a green resolution message to destinations that received the original alert.

The rule test delivers matching findings to real channels. Use the channel test to verify connectivity first.

## Choose a destination

| Channel | Required information | What to verify |
| --- | --- | --- |
| Email | SMTP host, port, TLS mode, sender and recipients | Use the hostname on the server certificate. Supply both username and password for authenticated SMTP. Leave both empty for an anonymous relay. |
| Webhook | HTTP endpoint, method and any required headers | Confirm which method the receiver accepts, and check its access policy and HTTP status. |
| Mattermost | Server URL, channel ID and access token | Confirm the token can post in the selected channel and that NetBox trusts the server certificate. |

Use the TLS mode required by the mail administrator. STARTTLS upgrades an SMTP connection, commonly on port 587. Implicit TLS starts the handshake immediately, commonly on port 465. Keep certificate verification enabled. A private CA must be trusted by both the web process and the worker.

## Test a channel and a rule

Open **Alert Channels** and inspect the destination before testing. Use a test recipient or channel for the first send. A channel test exercises the destination. A rule test evaluates matching findings and can send real notifications. Check your permissions, the notification switch and the available findings first.

For a basic expiry reminder, select **Expiring Certificate** and **Expired Certificate** on an alert rule. Assign an enabled channel, include active findings, and set the cooldown. Set the repeat interval to 0 if you want one notification per occurrence. Enable recovery if the destination should receive a follow-up when the finding resolves. Save the rule and check [delivery history](LOGS.md#alert-deliveries-and-key-access).

Test the destination from its channel page. Review recent attempts in Logs.

## Interpret failed deliveries

The error column identifies the failed operation and any available operating system, TLS or SMTP status. The plugin omits raw server replies, which can include addresses and credentials.

| Result | Next check |
| --- | --- |
| DNS lookup or `EAI_NONAME` | Resolve the configured hostname from the NetBox web and worker environments. |
| `ECONNREFUSED` | Confirm the server is listening on that port and accepts connections from NetBox. |
| Timeout or unreachable network | Check routes and firewall policy from the process that attempted delivery. |
| STARTTLS unavailable or TLS handshake failure | Confirm the port and mode match. For an X.509 error, check the hostname, validity and issuing chain. |
| SMTP 535 during authentication | Verify the account, saved password and permission to use SMTP authentication. |
| SMTP 550 or 554 | Check the reported stage. The relay may restrict sender addresses, recipients or message submission. |

## Missing scheduled alerts

- Confirm the RQ worker is running and inspect **Settings → Notifications & schedules**. Scanning and alert evaluation run on separate intervals.
- Find the underlying issue in **Logs → Health findings**. Check its condition, status and severity against the rule. For expiration alerts, also check the certificate’s trigger interval.
- On the affected object, check the effective values on **Monitoring** and **Notifications**. A disabled master switch overrides local preferences.
- Confirm the rule and channel are enabled. A zero repeat interval sends once per occurrence. Cooldown limits repeated notifications. Recovery requires the rule’s recovery option.

Each eligible evaluation retries failed deliveries. Only successful sends consume the repeat interval. Per-attempt transient retries respect the configured retry count and backoff. A destination can accept a message before a timeout, so duplicates remain possible. Expiration escalates the warning without a recovery notification. Unassigned retired and superseded certificates are excluded from expiry reminders. A service assignment, direct or through a bundle, keeps them monitored. When scheduled scans are enabled, the alert job can advance an open expiry warning to expired between scans. Select both conditions to receive both types of notification.

## Integrations

NetBox Event Rules can consume certificate events. On NetBox 4.7 the certificate notification action can send through a configured channel. Scheduled messages omit absolute NetBox links when there is no web request. See the [API guide](API.md) for programmatic configuration.
