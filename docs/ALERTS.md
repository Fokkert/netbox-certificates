# Alert delivery

A health scan creates or updates findings. An alert rule selects findings and sends them through one or more channels. A channel describes a single destination. Several rules can share it.

## Send a first test

1. Under **SSL Certificates → Administration → Settings → Notifications & schedules**, enable notifications. Review existing enabled rules before turning on delivery.
2. Open **Administration → Alert Channels** and create a channel. Start with a destination you control. You can leave the channel disabled for scheduled use while testing it.
3. Save the channel, open it and select **Test**. This sends a real sample to the configured destination without requiring a finding.
4. Open **Administration → Logs → Alert deliveries & key access**. Check the latest entry for the channel. A delivered status means the destination accepted the request. For email, also confirm receipt in the expected mailbox.
5. Enable the working channel and create an **Alert Rule**. Choose the findings and scope, select the channel and enable the rule. A rule test evaluates matching findings and bypasses cooldown, so it can send several real notifications.

For a single default rule, administrators can use **Settings → Notifications & schedules → Email & webhook delivery**. The test buttons there save changes before sending. Review additional rules if recipients receive duplicates.

## Rule conditions

Select one or more exact findings under **Send an alert for**. A rule matches any selected condition. Leave the name blank to use the condition names. Filters such as severity, status, service and group further restrict delivery.

| Condition | Code | Trigger |
| --- | --- | --- |
| Expiring Certificate | `CERT_EXPIRING` | The certificate is still valid and its alert trigger is due. An early trigger can precede the global warning window. |
| Expired Certificate | `CERT_EXPIRED` | The certificate has passed its expiration date and delivery is due. |
| Partial Bundle | `BUNDLE_INCOMPLETE` | The bundle contains fewer than two of the three primary components (certificate, key and CSR). |

Expiration conditions are selected by default. Partial Bundle requires explicit selection. For separate recipients or different schedules, create one rule per condition. Review overlapping rules before enabling delivery.

## Choose a destination

| Channel | Required information | What to verify |
| --- | --- | --- |
| Email | SMTP host, port, TLS mode, sender and recipients | Use the hostname on the server certificate. Supply both username and password for authenticated SMTP. Leave both empty for an anonymous relay. |
| Webhook | HTTP endpoint, method and any required headers | Confirm which method the receiver accepts, and check its access policy and HTTP status. |
| Mattermost | Server URL, channel ID and access token | Confirm the token can post in the selected channel and that NetBox trusts the server certificate. |

Use the TLS mode required by the mail administrator. STARTTLS upgrades an SMTP connection, commonly on port 587. Implicit TLS starts the handshake immediately, commonly on port 465. Keep certificate verification enabled. A private CA must be trusted by both the web process and the worker.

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

## If the test works but scheduled alerts are missing

- Confirm the RQ worker is running and inspect **Settings → Notifications & schedules**. Scanning and alert evaluation run on separate intervals.
- Find the underlying issue in **Logs → Health findings**. Check its status, severity and scope against the rule. For expiration alerts, also check the certificate’s trigger interval.
- On the affected object, check the effective values on **Monitoring** and **Notifications**. A disabled master switch overrides local preferences.
- Confirm the rule and channel are enabled. A zero repeat interval sends once per occurrence. Cooldown limits repeated notifications. Recovery requires the rule’s recovery option.

Scheduled deliveries can retry transient failures. A mail server may accept a message even when the connection drops before acknowledgement. Check the relay log before manually resending.

## Integrations

NetBox Event Rules can consume certificate events. On NetBox 4.7 the certificate notification action can send through a configured channel. Scheduled messages omit absolute NetBox links when there is no web request. See the [API guide](API.md) for programmatic configuration.
