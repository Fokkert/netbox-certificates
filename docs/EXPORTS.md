# Exports

## Preview a transfer

Open **Export inventory** and select the object types. **Preview and validate** shows counts and the total uncompressed file size. Select **Proceed with export** to download or **Cancel** to adjust your selection. Permissions and data are checked again on download. Previewing private keys can generate access audit records because it verifies decryption.

Filtered material and object archive links show the preview first. Use **Download archive** to continue. Direct single-file downloads return the selected material. Table CSV exports include only permitted object properties. Custom NetBox export templates receive scalar values, so templates using relationships must be updated.

## What leaves NetBox

- Certificates, CA certificates, CSRs and keys are exported as material. ZIP and TAR archives omit manifests, database identifiers, plugin versions, original upload names, tags, owner references and relationship lists.
- Bundle options let you include certificate chains, separate keys or PFX files. Use a strong PFX password and a protected destination for any archive containing keys. The PFX option protects the PFX file only. ZIP and TAR containers themselves are unencrypted.
- Services and groups use JSON object properties. Exported service properties include hostname, SNI, port and URLs. Treat them as internal data. Alert settings secrets, delivery recipients, linked endpoints, arbitrary notes and custom fields are omitted. Other report types contain a limited set of scalar fields and cannot be restored as inventory.
- Cryptographic files retain their intrinsic contents including names, issuer and validity. Local matching can independently identify related material when it is imported.

## Scope and validation

The exporter applies [permissions](PERMISSIONS.md) and current filters. A bundle requires access to every included member. A failed permission check or key decryption prevents partial archive delivery. The inventory exporter processes rows in chunks and spools larger output to temporary storage.

Use [Imports](IMPORTS.md) for cryptographic material and [Groups and services](BACKUPS.md) for object properties. Large inventories may need filtered batches for reimport. Use a database backup for disaster recovery.
