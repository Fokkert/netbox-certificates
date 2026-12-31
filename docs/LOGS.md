# Logs and investigation

Open **SSL Certificates → Administration → Logs**. Choose the tab that answers your question. Each table respects object visibility, so two users can see different results.

| Question | Where to start |
| --- | --- |
| Which object needs attention? | Health findings |
| Did the endpoint present the new certificate? | Service & revocation checks → Service certificate checks |
| When did NetBox last check revocation? | Service & revocation checks → Revocation checks |
| Did a destination accept an alert? | Alert deliveries & key access → Alert deliveries |
| Which operation accessed a key? | Alert deliveries & key access → Private-key access |
| Which global settings changed? | Administration → Settings → Settings history |

## Health findings

Run a health scan after changing inventory if you have the scan permission. Filter by severity, status or condition to narrow the list. Open a finding through its summary.

1. Start at **Affected Object**. The link opens the primary record. The type and NetBox ID distinguish records with similar names. When a record is unavailable, the field stays visible without a broken link. Administrators can see the recorded type and ID of a deleted target.
2. Check the summary, severity and condition code. A **Related Object** can identify the other endpoint of a mismatch.
3. Compare **Details** and **Evidence** with the object’s current settings. Check **First Detected**, **Last Detected** and the occurrence count to understand how long the issue has been observed.
4. Edit the workflow status if authorized. The affected object is read-only on the edit page. Add a comment about the next action or the reason for an exception.
5. Correct the underlying problem and run a new scan. Verify the finding status and any recovery delivery.

### Workflow states

| State | Operator action |
| --- | --- |
| Active | Investigate the reported issue. |
| Acknowledged | Record that someone is handling the issue. Check whether any rule includes acknowledged findings. |
| Ignored | Document why the finding is an intentional exception. Revisit the exception when requirements change. |
| Resolved | Confirm that the issue has cleared. A later recurrence may make the finding active again. |

An operator needs access to both the finding and the referenced objects. Changing status requires the corresponding workflow permission. See [Permissions](PERMISSIONS.md) and [Health checks](HEALTH-AND-VALIDITY.md).

## Service and revocation checks

Use the service check table to compare the endpoint, result and timestamp. A mismatch means the observed certificate differed from the expected inventory. Check whether the service has several endpoints and whether a deployment is still in progress. A connection failure means NetBox could not complete the comparison. Review [service setup](SERVICES.md) before changing the expected certificate.

For a revocation result, compare the certificate name and ID, method, timestamp, result and reason. An unavailable responder or stale response leaves uncertainty about certificate status. Inspect the recorded evidence and the certificate’s CRL or OCSP locations before repeating the check. Set the [method and interval](PREFERENCES.md#revocation-checks) globally and review any per-certificate overrides.

## Alert deliveries and key access

For alerts, locate the delivery for the relevant rule, channel and finding. Check its result, attempt count and error. A delivered message was accepted by the destination. Check downstream routing when the recipient did not see it. If there is no delivery attempt, follow the [missing alert checklist](ALERTS.md#missing-scheduled-alerts).

For key access, compare the key ID and name, actor, operation, result and response status. Decryption, failed decryption and denied access have separate results. A successful decryption can occur during signing or export. Use the operation field to distinguish them. Avoid copying private material into journal entries or support reports.

## Settings history

Superusers can open **Settings history** from the Settings landing page. Each entry identifies the time, actor, changed fields and result. Use this to correlate a changed schedule or global switch with unexpected monitoring behavior. Service and revocation history retention is configured separately under **Notifications & schedules**.
