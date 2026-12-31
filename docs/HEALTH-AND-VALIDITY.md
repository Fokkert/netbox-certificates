# Certificate health

**Overview** summarizes expiration and open findings. Use **Administration → Logs → Health findings** to run a scan, filter results and inspect evidence. Scheduled scans require a running NetBox RQ worker and an enabled schedule.

## What gets checked

Core scans cover certificate dates, weak certificate and private key algorithms, mismatched certificate and key pairs, and service hostnames. Live TLS comparisons require both the global service check setting and the individual service switch. Revocation runs on its own schedule when configured.

**Settings → Monitoring & expiration → Run extended checks** adds issuer chains, CSR checks, incomplete bundles, unassigned items, services without certificates, key reuse, duplicates and policy checks. Use **Default checks and alerts** and **Extended requirements** to adjust individual checks. While extended checks are off, their previous findings stay in Logs and are excluded from the overview and rule delivery.

## Reading the validity bar

The label inside the bar shows whole days left, with **&lt;1 day** for the final partial day. The fill and color show how much of the original validity interval remains. A 90-day certificate with 45 days left shows **45 days** on a half-filled light green bar. A one-year certificate with the same number of days left has a shorter, red bar.

| Remaining | Color |
| --- | --- |
| 70% to 100% | Dark green |
| 40% to below 70% | Light green |
| 15% to below 40% | Amber |
| Below 15% | Red |

Future certificates show their full duration. Expired certificates show zero. Missing or reversed dates show a dash. Check **Status** for the certificate’s current state.

## Certificate Expiration widget

On your NetBox dashboard, edit the **Certificate Expiration** widget and set **Days remaining**. The default is 30. Set 60 to list certificates expiring in less than 60 days. The list excludes expired certificates and certificates exactly at the cutoff. The expired count is separate. Each widget has its own window and only includes certificates you can view.

## Expiration

The scanner compares the current time with the certificate validity interval. Before the start date it reports **Certificate Not Yet Valid**. Within the warning window it reports **Expiring Certificate**. After the end date it reports **Expired Certificate**.

Configure the warning window under **Settings → Monitoring & expiration**. The default is 30 days. The per-certificate alert trigger determines when an expiration finding is eligible for delivery. An earlier per-certificate trigger can generate an informational finding before the warning window. Both the rule and the relevant notification preferences must permit delivery.

## Investigation

1. Open the affected record and compare its identity, issuer, validity and assignments with the expected deployment.
2. Review the check evidence. For [service comparisons](SERVICES.md), verify the hostname, port and SNI. For revocation, inspect the method, response and timestamp.
3. Acknowledge findings under investigation. Use Ignore for intentional exceptions. Correct the underlying issue and rescan to verify resolution.

Use [certificate requirements](POLICIES.md) to configure local checks and [alert rules](ALERTS.md) to route specific findings.

## Monitoring coverage

Overview shows recent delivery failures and the last evaluation and successful delivery for authorized readers. With revocation monitoring enabled, certificate readers see counts of eligible never-checked and overdue certificates within their scope. The hourly job processes every due certificate, starting with never-checked records. Database fetches are batched without a per-run certificate count limit. When the worker approaches its time budget, it queues the remaining checks from the last processed position. Each continuation rechecks eligibility. Review worker capacity if overdue counts keep growing.

A verified revocation takes priority and stays recorded. A verified good result clears inconclusive findings unless the certificate was already verified revoked. Each method’s result stays in check history. When a URL is removed or an object is deleted, its findings close without sending a recovery message.

When checking both methods, a verified revoked result takes precedence, followed by good, unknown, stale and error. Consult the per-method logs for incomplete checks. Last verified evidence may predate an unsuccessful attempt. A repeated detection updates the last observation. The occurrence counter increases when a resolved problem returns.
