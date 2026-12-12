# Permissions

NetBox object permissions determine record visibility and the actions available to each user. Grant only the actions required for the role. A visible record can still require a separate permission to download or export it.

## Standard actions

The standard actions on user-managed objects are `view`, `add`, `change` and `delete`.

Bulk operations apply the same ObjectPermission-restricted querysets.

## Cryptographic actions

| Object | Custom actions |
| --- | --- |
| Certificate | `download`, `check_revocation` |
| Private Key | `download`, `use` |
| CSR | `download` |
| Bundle | `export`, `export_pfx` |

Certificate and CSR views include public PEM. Private key plaintext requires a superuser to export, including when it is included in a bundle.

## Management actions

| Object | Custom actions |
| --- | --- |
| Group | `archive_export` |
| Service | `archive_export` |
| Object Link | `archive_export` |
| Health Finding | `run_healthscan`, `acknowledge`, `ignore`, `resolve`, `archive_export` |
| Alert Channel | `archive_export` |
| Alert Rule | `archive_export` |
| Alert Event | `archive_export` |

Django permission codenames include the following examples.

```text
netbox_certificates.run_healthscan_healthfinding
netbox_certificates.archive_export_service
```

## Scope and restrictions

- Global settings and [metadata restore](BACKUPS.md) require a superuser. REST writes also require a write-enabled token.
- Per-object monitoring and notification preferences require visibility and change permission for the object.
- Imports require add permission for each submitted type, visibility of reused objects and change permission for updates. The import rolls back if a required operation is denied.
- Group membership edits require change permission for each affected object. Automatic links are read-only. Manual links require permission on the link and visibility of both endpoints.
- CSR generation with an existing private key requires permission to use it. Generating a new key requires permission to add it. The associated CSR and bundle operations are also permission checked.
- Manual delivery requires the corresponding action permission. It respects the operator’s access to rules, findings and channels. Delivery records require visibility of their linked objects.
