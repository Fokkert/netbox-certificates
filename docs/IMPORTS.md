# Imports

## Export validation

Choose **Preview and validate** to check parsing, model validation, matching, permissions and bundle creation. Review counts in the new tab and return to the original form to import. Preview changes are rolled back. The final submission revalidates against the current inventory. Legacy manifest checksums are verified when present. Versions and links are ignored.

## Mixed cryptographic inventory

Use **Import Objects** or multipart `POST /api/plugins/certificates/import-objects/`. Upload several files using the repeated `files` field. Certificates (including CAs), private keys, CSRs, bundles, and chains can be mixed in one request. Content is detected independently of file extensions.

Supported content: PEM, DER, PKCS#7/CMS, PKCS#12/PFX, ZIP, TAR and compressed TAR. RAR requires the optional dependency and its extraction backend. A PEM file can contain multiple object types. Nested archives can contain several independent bundles. `password` decrypts PEM/PFX material; `archive_password` unlocks archive members. Split inputs into separate requests when they need different passwords.

The complete batch is parsed and checked before writes. Invalid members, tampered CSR signatures, invalid model data, and unauthorized changes reject the batch without partial imports. CA-only import additionally requires every parsed object to be a certificate with Basic Constraints `CA=true`.

Set ownership, groups, description and comments after import in the object editors. The UI and API accept material only.

## Identity and relationships

Certificate and CSR fingerprints and private-key public fingerprints identify duplicates. Existing visible objects are reused. Hidden matches cause an atomic rejection.

Matching public keys indicate compatible material. They do not establish which request led to issuance. Automatic bundles avoid assigning ambiguous CSRs or attaching a later request to an older certificate. Reconciliation checks permissions to create or change affected bundles.

`import_chain=true` includes CA certificates embedded alongside leaf material. The UI enables this by default. Turn it off to omit those accompanying certificates; a standalone CA file is still imported. The CA-only action always validates the full input.

The importer retains normalized certificate and CSR material, encrypted private keys and parsed inventory metadata. Uploaded files, source filenames, input formats and archive reports are discarded. Exports assemble new files from the stored objects. Keep any original files you need separately.

## Limits

- Combined uploaded bytes: 64 MiB.
- Counted expanded content, including nested containers: 128 MiB.
- File/parsed-object limit: 10,000; archive containers also count toward the file limit.
- Maximum archive nesting: three levels.

Proxy and NetBox request limits may impose a lower upload limit. Split larger batches. Archive members are read without extracting files onto server paths; absolute paths and parent traversal are rejected.

The cryptographic importer skips recognized manifests, readme files, operating system files and inventory JSON in the objects and legacy metadata folders. Other invalid files reject the batch.

Use [Groups and services](BACKUPS.md) for transfers of those object properties. Existing assignments are preserved.

## API results

A successful multipart import returns counts for created and reused objects, reconciled bundles and skipped files. Use a write-enabled token and add permission for each type. Include `preview=true` for validation only.

## Defaults and immutable material

Configure default chain import under **Overview, imports & CSRs**. Import replacements as new certificates. Local key and issuer checks can identify matches. Renewal history is not automatically inferred. Review [renewal steps](GUIDE.md#example-renewal).

The Overview CA card opens the filtered Certificates list. Its **Import CA Certificates** action retains strict CA-only validation. CA import/export API routes remain available.
