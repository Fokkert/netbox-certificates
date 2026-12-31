# Compatibility

The [compatibility matrix](README.md#compatibility-matrix) defines the NetBox and Python version requirements. Use the same plugin build on all web and worker nodes.

## Data interchange

Version 2.8 exports omit plugin versions, manifests and object associations. The importer accepts previous plugin archives, checks legacy file lists and checksums when present, and ignores their version and relationships. Older versions may reject new group and service files. Upgrade the destination first.

Standard PEM, DER, PKCS#7 and PKCS#12 files do not identify an exporting application. They are validated as cryptographic material. Only import files from trusted sources. Use database backups and the encryption key for disaster recovery.
