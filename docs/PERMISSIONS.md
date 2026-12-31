# Permissions

NetBox object permissions determine record visibility and the actions available to each user. Grant only the actions required for the role. A visible record can still require a separate permission to download or export it.

## Grant access

Open **Admin → Permissions** and add an enabled permission. Select **NetBox Certificates → Certificate**, select the **view_plugin** action and assign the users or groups. On versions with an **Additional actions** text box, enter the short action name there if it has no checkbox. Save the permission.

The base grant opens the plugin overview. Without it, regular users cannot open plugin pages, query plugin records or use plugin actions, even with individual object permissions. Superusers have implicit access. Use separate permissions for specific object types and apply any record constraints to those grants.

| Role | Grants in addition to view_plugin |
| --- | --- |
| Certificate reader | Certificate → View |
| Certificate importer | Certificate → View and Add. Add matching grants for CSRs or keys in mixed uploads |
| Key custodian | Private Key → View and download, constrained to the permitted keys |
| Bundle exporter | Bundle → View and export. Add export_pfx for PFX, plus View and download for every included private key |
| Health operator | Health Finding → View and run_healthscan, plus View on affected and related objects |

Enter `download` as the action for **Private Key**. NetBox builds the permission name `netbox_certificates.download_privatekey` internally. Signing with a stored key uses `use` and does not grant permission to download it.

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

Bundle transfers require View and download on each included certificate, chain certificate, CSR and key, in addition to the applicable Bundle actions. The whole transfer is refused if an included member is unauthorized.

## Management actions

| Object | Custom actions |
| --- | --- |
| Group | `archive_export` |
| Service | `archive_export` |
| Object Link | `archive_export` |
| Health Finding | `run_healthscan`, `acknowledge`, `ignore`, `resolve`, `archive_export` |
| Alert Channel | `archive_export`, `test` |
| Alert Rule | `archive_export`, `test` |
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
