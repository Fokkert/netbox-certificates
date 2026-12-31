# Inventory workflows

Open **SSL Certificates → Inventory**. Use a list to find a record, then open its name to inspect full details. The [column guide](MODELS.md#inventory-lists) describes default and optional fields. Existing NetBox preferences can change the order. Use the table configuration to restore defaults.

## Certificates

Use **Import Objects** to load a certificate or add a certificate by pasting its material. Keep the certificate even if the private key is held outside NetBox. Check the subject, serial number, issuer and SHA256 fingerprint before assigning it to a service.

| Field | How to use it |
| --- | --- |
| Status | Check whether the dates are current, expired, invalid or in the future. A scan refreshes stored status. |
| Lifecycle | Record the operational stage, such as issued, in use, pending retirement or retired. This is managed independently of the dates. |
| Validity | Read the remaining whole days. The color and amount of fill depend on the original validity interval. Check Valid From for future certificates. |
| Alert Trigger and Trigger Unit | Enter a positive lead time and unit together. For a reminder six weeks before expiry, use 6 and Week. Configure an expiration rule and channel separately. |
| Is CA | Identifies certificates carrying the CA flag. Inspect Basic constraints on the X.509 Extensions tab. |
| Parent Certificate | Follow the immediate issuer in the chain. Import missing issuer certificates before investigating an unresolved chain. |
| Certificate Authority | Select or review the logical issuer record used to organize certificates. |
| Requester | Record the contact or contact group that requested the certificate. |
| Private Key and CSRs | Check which visible records share the same public key. A matching key can be associated with several renewals. |

When an issuer supplies a renewed certificate, import it as a new record. Updating the friendly name or lifecycle of the old record leaves its signed material unchanged. Review the [renewal walkthrough](GUIDE.md#example-renewal) before retiring the old assignment.

## Certificate Authorities

The authority represents an issuer. Its certificates have their own inventory records, dates and extensions. Import a root or intermediate with **Import CA Certificates**. The CA-only action requires every submitted item to be a certificate with the CA flag set.

Open the authority to review its certificates. Edit ownership, tags, comments and description to record how the issuer is used. Automatic association uses locally available issuer material. When a parent cannot be established uniquely, inspect the issuer and subject identifiers and make sure the expected chain is present. Assigning an authority in inventory does not install it in a trust store.

## Certificate Templates and CSRs

Use a template to repeat common subject and extension choices. Open **CSRs** to inspect requests and track which have matching certificates. The [CSR guide](CSR.md) covers generation, reviewing a request and matching the issued certificate.

## Private Keys

Inspect the algorithm, size or curve, status, public key fingerprint and linked objects. Compare the **public key fingerprint** when matching a key with a CSR or certificate. A digest of the key’s serialized material identifies a different representation and will differ from a certificate fingerprint.

Use the status to record active, retired or compromised keys. Status changes do not revoke a certificate at the issuer or replace a deployed key. Follow your incident procedure if a key is compromised.

Private key material remains encrypted in the database. Using an existing key for a CSR and downloading that key require [separate permissions](PERMISSIONS.md). The object detail shows public key information. Check [private key access records](LOGS.md#alert-deliveries-and-key-access) when investigating a download.

## Bundles

Bundles form automatically when compatible material shares a public key. Open a bundle to check its certificate, key, CSR and any chain members. **Complete** means all three primary objects are present. **Partial** can be expected, for example while waiting for a certificate after generating a CSR. A certificate and key can also be a useful partial bundle without a recorded request.

Edit organizational metadata on the bundle. Supply missing material through [Imports](IMPORTS.md). A renewal can share a private key with an older certificate, so verify the certificate serial number and expiration before choosing a bundle for deployment. Select the [export format](EXPORTS.md) and chain options appropriate for your destination.

## Groups

Choose the membership type before adding members. A Certificates group can contain certificates, a Services group can contain services, and the same pattern applies to keys, CSRs and bundles. Choose **Groups** for a parent that contains subgroups. Mixed groups are reserved for existing records.

For example, create a parent for a project and two children, one for certificates and one for services. Assign each record to the matching child. Use group filters to find the records later. Group membership organizes inventory. Configure user access with NetBox permissions and select alert conditions in Alert Rules.

Use [Backup and Restore](BACKUPS.md) when transferring groups or service assignments. Restore inventory references before importing the metadata that depends on them.

## Services

Assign each expected certificate or bundle to the service where it is deployed. Use [Services and live checks](SERVICES.md) to configure the endpoint, SNI, additional URLs and comparison settings.

## Object tabs

- **Health** shows findings connected to this record. Open a summary to inspect evidence and follow the affected object.
- **Object Links** records relationships with other visible records. Use an explicit link for operational context. Key matching and issuer discovery are derived from cryptographic material.
- **Monitoring** and **Notifications** let you [override defaults](PREFERENCES.md#override-a-default) for this object.
- **Journal** is for operator notes. **Changelog** records changes to the NetBox object.

### X.509 extensions

The table contains one row per recorded extension. The first column shows its name, OID and any critical flag. The second lists the recorded values. Expand **more values** for long lists. On a private key, the same table groups extensions by matching certificate or CSR. Each group links to the visible source record.

| Extension | What to look for |
| --- | --- |
| Subject alternative names | Check the DNS names, IP addresses, email addresses and URIs against the request. |
| Basic constraints | Check the CA flag and any path length limit. |
| Key usage | Review enabled operations first, then expand the remaining flags. |
| Extended key usage | Confirm the intended purpose, such as TLS server or client authentication. |
| Subject and authority key identifiers | Compare identifiers when investigating candidate issuers. |
| CRL distribution points and authority information access | Review the published revocation and issuer locations. |

A critical flag comes from the certificate or request. It is separate from the severity of a health finding. **No extensions recorded** means the plugin has no extension values for that object. On a key, an empty list can also mean no matching public records are visible to you.
