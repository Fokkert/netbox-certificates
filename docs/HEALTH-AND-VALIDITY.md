# Certificate health

**Overview** summarizes expiration and open findings. Use **Administration → Logs → Health findings** to run a scan, filter results and inspect evidence. Scheduled scans require a running NetBox RQ worker and an enabled schedule.

## Expiration

The scanner compares the current time with the certificate validity interval. Before the start date it reports **Certificate Not Yet Valid**. Within the warning window it reports **Expiring Certificate**. After the end date it reports **Expired Certificate**.

Configure the warning window under **Settings → Monitoring & expiration**. The default is 30 days. The per-certificate alert trigger determines when an expiration finding is eligible for delivery. An earlier per-certificate trigger can generate an informational finding before the warning window. Both the rule and the relevant notification preferences must permit delivery.

## Investigation

1. Open the affected record and compare its identity, issuer, validity and assignments with the expected deployment.
2. Review the check evidence. For [service comparisons](SERVICES.md), verify the hostname, port and SNI. For revocation, inspect the method, response and timestamp.
3. Acknowledge findings under investigation. Use Ignore for intentional exceptions. Correct the underlying issue and rescan to verify resolution.

Use [certificate requirements](POLICIES.md) to configure local checks and [alert rules](ALERTS.md) to route specific findings.
