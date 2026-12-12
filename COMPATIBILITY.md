# Compatibility

The [compatibility matrix](README.md#compatibility-matrix) defines the NetBox and Python version requirements. Use the same plugin build on all web and worker nodes.

## Data interchange

Plugin archives and service or group metadata require an exact match between the export's `plugin_version` and the installed version. Versionless plugin metadata and incompatible manifests are rejected. A manifest includes the file index and SHA-256 checksums for integrity checking.

Standard PEM, DER, PKCS#7 and PKCS#12 files do not identify an exporting application. They are validated as cryptographic material. Only import files from trusted sources. Use database backups and the encryption key for disaster recovery.
