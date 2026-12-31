# Certificate health

**Overview** summarizes expiration and open findings. Use **Administration → Logs → Health findings** to run a scan, filter results and inspect evidence. Scheduled scans require a running NetBox RQ worker and an enabled schedule.

## What gets checked

Core scans cover certificate dates, weak certificate and private key algorithms, mismatched certificate and key pairs, and service hostnames. Live TLS comparisons require both the global service check setting and the individual service switch. Revocation runs on its own schedule when configured.

**Settings → Monitoring & expiration → Run extended checks** adds issuer chains, CSR checks, incomplete bundles, unassigned items, services without certificates, key reuse, duplicates and policy checks. Use **Check defaults and extended requirements** to adjust individual checks. While extended checks are off, their previous findings stay in Logs and are excluded from the overview and rule delivery.

## Reading the validity bar

The centered percentage shows how much of the certificate’s validity interval remains. A 90-day certificate with 45 days left shows 50% in light green. The lower right shows whole days left, with **<1 day** for the final partial day.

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
