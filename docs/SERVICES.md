# Services and live certificate checks

A service connects an endpoint or application to the certificates, keys, CSRs and bundles it uses. You can record assignments before enabling any outbound checks.

## Set up a service

1. Create a record under **SSL Certificates → Inventory → Services**. Enter a recognizable name, environment, protocol and primary URL.
2. Assign the expected certificate or a bundle that contains it. During a planned rollout you can assign both the current and replacement certificates, then remove the retired one after verification.
3. For a virtual host, set the SNI name when it differs from the connection hostname. Specify the port if the service uses a nonstandard listener.
4. Save the record. Use **Monitoring** to choose whether checks apply and **Notifications** to control which findings may trigger alerts.

## Compare the live certificate

Enable **Administration → Settings → Monitoring & expiration** and **Check live certificate** on the service. Confirm global monitoring and the service check are enabled. Additional URLs are checked independently only when you enable that option on the service.

Run a scan from **Administration → Logs → Health findings**, then open **Service & revocation checks**. The checker uses direct TLS for HTTPS and other supported TLS protocols. It can also negotiate TLS with PostgreSQL and MySQL. It sends no application credentials or HTTP request.

| Result | Meaning |
| --- | --- |
| Match | The leaf certificate’s SHA-256 fingerprint matches an assigned certificate or bundle certificate. |
| Mismatch | The endpoint presented a different certificate. Check SNI, load balancer nodes and recent rotations. |
| Connection failed | The comparison could not be completed. Verify the hostname, port, protocol and network path from NetBox. |

A fingerprint match does not validate trust, hostname coverage or expiration. Inspect those separately. Use [service backups](BACKUPS.md) to move assignments between installations after importing the referenced material.

## Ports and incomplete observations

An explicit port in the primary URL takes precedence, followed by the configured service port and the protocol default. Additional URLs use their own explicit port or scheme default. Missing expected material is logged as unconfigured. The scanner leaves an existing mismatch open until a successful comparison confirms a match. A connection failure leaves the last observed mismatch timestamp unchanged.
