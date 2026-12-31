# Inventory and operational models

| Model | Purpose |
|---|---|
| Certificate | Immutable X.509 certificate; calculated validity and separately managed lifecycle |
| CertificateAuthority | Manually managed logical organization/issuer record |
| PrivateKey | Encrypted real key material, public identity, algorithm/curve and operational status |
| CSR | Immutable request, parsed extensions, originating template and preferred authority |
| CertificateTemplate | Optional validated generation defaults and preferred authority |
| Bundle | Stable certificate/request identity with matching key, CSR and chain members |
| ArtifactGroup | Typed group hierarchy with native flat list and membership controls |
| Service | Explicit artifact assignments and opt-in per-endpoint certificate observations |
| HealthFinding | Persistent issue, evidence, status, scope and detection/recovery timestamps |
| AlertRule/AlertChannel/AlertEvent | Notification matching, encrypted transports and delivery history |
| ObjectLink | In-context relationships and API management; no standalone inventory page |

Certificate, PrivateKey, CSR and Service have nullable native Contact and ContactGroup
references labelled Requester. Clearing or deleting a contact does not delete inventory.
Logical CAs survive deletion of their associated certificate records. Automatic CA
association uses locally verified certificate signatures; ambiguous results stay unassigned.

Certificates sharing an SPKI retain distinct bundles. Partial bundles fill missing
compatible members without replacing an earlier certificate.
Issuer material is never retrieved through AIA. Passive renewal inference is disabled.

Parsed certificate/CSR material and public-key metadata are read-only. Private keys and channel secrets use the same Fernet keyring. Material is absent from
ordinary API/GraphQL responses and native snapshots. Exports retain separate permissions.

Private settings and history tables record service checks, revocation checks,
sensitive accesses and administrative changes. Settings audit stores changed field
names, not values. Service/revocation cleanup is bounded; zero retention days means
retain indefinitely. Key-access/settings audit is retained independently.

## Inventory lists

NetBox uses these default columns in order. Customize each table to add relationships or standard fields such as ID, Created and Last updated.

| List | Default columns |
| --- | --- |
| Certificates | Name, Status, Description, Validity, Valid From, Expires At, Is CA, Parent Certificate, Private Key |
| Private Keys | Name, Description, Key Type, Key Size, Certificates, CSRs, Bundles |
| CSRs | Name, Description, Key Type, Key Size, Certificates, Private Keys, Bundles |

Alert Trigger and Trigger Unit are optional certificate columns. Fingerprints and SHA256 hashes are available on keys and CSRs. Open an object to inspect cryptographic details. Material cannot be selected as a table column.

## Inspect a record

On a certificate or CSR, compare the subject, public key fingerprint and public PEM with the source file. Open **X.509 Extensions** to review the recorded OIDs, critical flags, names and constraints. A private key has no X.509 extensions. Its tab groups data from certificates and CSRs you can view that have the same public key fingerprint.

Use **Journal** for operator notes. Authorized users can start a download or bundle export from any object tab. Downloading a private key requires View and download on that key. The object pages never display private key material.

See [per-object preferences](PREFERENCES.md) to change monitoring or alert eligibility after saving an object.
