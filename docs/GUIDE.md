# Operator guide

Open **SSL Certificates** in the NetBox navigation. The menu follows your [permissions](PERMISSIONS.md). A reader may see Overview and Certificates while a certificate administrator sees additional inventory and workflow actions.

## General

### Overview

Use the inventory totals to open a list and inspect its records. Counts reflect the objects your account can see. An empty section can mean that you lack permission for the corresponding object type.

- **Needs attention** lists up to eight active or acknowledged findings, ordered by severity and most recent detection. Open a summary to investigate. [Logs](LOGS.md) has the full list and filters.
- **Expiration schedule** shows expired and approaching certificates, earliest expiry first. Open a certificate to check its issuer, parent and service assignments. The warning window and list length are [global settings](PREFERENCES.md).
- **Endpoint checks** summarizes the last 14 days. Compare recent mismatches with planned certificate changes. See [Services](SERVICES.md) to investigate a single endpoint.
- **Run a fresh check** starts a manual scan for an authorized operator. Use it after an import or deployment and review the resulting findings.
- **Notification delivery** helps identify failed attempts. Open the delivery log to find the channel, rule and recorded result.

On the main NetBox dashboard add **Certificate Expiration**. Edit the widget to change **Days remaining**. A 60-day widget and a 30-day widget can coexist. The [validity guide](HEALTH-AND-VALIDITY.md) explains the difference between the widget, Overview and alert timing.

### Import Objects

Upload one or more files or an archive. Enter passwords only for inputs that need them. Decide whether to import accompanying CA certificates. Review the created and reused records after submission. Read [Imports](IMPORTS.md) for supported formats, deduplication, limits and permissions.

### Generate CSR

Prepare a request with a new key or use an authorized existing key. Review the requested names and extensions, submit the CSR to your issuer and import the signed certificate. Follow the [CSR walkthrough](CSR.md).

## Inventory

| Section | What you can do |
| --- | --- |
| [Certificates](INVENTORY.md#certificates) | Inspect validity, plan renewal, assign an authority and review issuer relationships. |
| [Certificate Authorities](INVENTORY.md#certificate-authorities) | Organize certificates by issuer and inspect CA certificate records. |
| [Certificate Templates](CSR.md#templates) | Save reusable request settings and a preferred issuer. |
| [CSRs](CSR.md#after-generation) | Find a pending request, inspect requested extensions and check for matching issued certificates. |
| [Private Keys](INVENTORY.md#private-keys) | Check public fingerprints and matching requests, manage key status and control downloads. |
| [Bundles](INVENTORY.md#bundles) | Review matching members and export the material needed for a deployment. |
| [Groups](INVENTORY.md#groups) | Build typed collections and nested groups for related inventory. |
| [Services](SERVICES.md) | Map certificates to endpoints and compare presented certificates with expected ones. |

Use the [column reference](MODELS.md#inventory-lists) to customize lists. For changes across several records, review [bulk operations](BULK_OPERATIONS.md) first.

## Administration

1. **Alert Channels** defines where messages go. Add destinations and verify connection settings with a controlled recipient.
2. **Alert Rules** selects conditions and channels. Check the [delivery guide](ALERTS.md) for timing, reminders and recovery behavior.
3. **Logs** records [findings, delivery attempts, private key access and checks](LOGS.md). Use the relevant tab to investigate a failed deployment or missing alert.
4. **Settings** controls [global defaults, schedules and history retention](PREFERENCES.md). Global settings require a superuser.

## Example renewal

Open the certificate from the expiration schedule. Record its service assignments and required names. Generate a replacement CSR or obtain the replacement through your existing issuer workflow. Import the issued certificate and verify the new serial number, validity and public key. Assign it to the service alongside the current certificate during rollout.

Deploy the replacement through your usual deployment process. Once a live check confirms the new fingerprint on each endpoint, remove the old assignment and update the old certificate’s lifecycle. Run another scan. Review unresolved findings and any recovery messages.
