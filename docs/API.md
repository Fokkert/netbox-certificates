# API reference

The REST base path is `/api/plugins/certificates/`. Grant [view_plugin on Certificate](PERMISSIONS.md) and the object permissions for the requested operation. Private key downloads require View and download on the key. Use a write-enabled token for mutations and sensitive material operations. Consult the API schema on the target NetBox instance for request fields and available filters.

The `extended_checks` preference defaults to false. Set it to true at `preferences/` to include the optional checks. Alert rules require one or more exact conditions in `finding_codes`. Remove `categories`, `object_types`, `services`, `groups`, `tag_names` and `owner_ids` from rule requests. Nonempty legacy filters cause a validation error to prevent unintentional delivery to a wider audience.

Imports no longer support `preserve_archive`. The inventory API omits source filenames and input formats. Export requests can still choose the output format.

## Resources

| Resource | Purpose |
| --- | --- |
| `certificates/`, `certificate-authorities/`, `certificate-templates/` | Certificate records, CA records and CSR defaults |
| `private-keys/`, `csrs/`, `bundles/` | Cryptographic inventory and relationships |
| `groups/`, `services/`, `object-links/` | Organization, deployment and links to NetBox objects |
| `health-findings/` | Evidence, severity, status and affected object |
| `alert-channels/`, `alert-rules/`, `alert-events/` | Destinations, conditions and delivery records |
| `preferences/`, `alert-settings/` | Global settings and default alert configuration for superusers |
| `activity/` | Operational history visible to the caller |

Use `GET` with a trailing slash for a collection or append `{id}/` for an individual inventory object. Follow the `next` link when paging through a collection. For example, with a NetBox v2 token in an environment variable, use the following read-only request.

```bash
curl --fail --silent --show-error \
  -H "Authorization: Bearer $NETBOX_TOKEN" \
  "$NETBOX_URL/api/plugins/certificates/certificates/?limit=50"
```

## Operations

| POST path | Effect |
| --- | --- |
| `import-objects/` | Parse multipart `files`, verify permission checks and import the batch |
| `certificate-authorities/import/` | Import CA certificates only |
| `export-inventory/` | Download selected inventory types as a ZIP archive |
| `import-metadata/` | Merge group or service properties from multipart `upload` and preserve assignments |
| `health-findings/refresh/` | Run a health scan |
| `health-findings/{id}/acknowledge/`, `ignore/`, `resolve/` | Update finding status using the corresponding action |
| `certificates/{id}/check-revocation/` | Request a revocation check |

Set `finding_codes` to an array of exact conditions on an alert rule. For example, `["CERT_EXPIRING", "CERT_EXPIRED"]` selects the two expiry conditions. Severity and finding status can narrow the matching findings. See [alert configuration](ALERTS.md) and [access controls](PERMISSIONS.md).

## GraphQL

The NetBox GraphQL schema exposes plugin queries prefixed with `ncm_` and types prefixed with `NCM`. Use the schema explorer for available relationships and field names. Private key material and encrypted delivery credentials are excluded. Use the dedicated, permission-controlled operations for material export.

## Preview and transfer changes in 2.8

Send `preview=true` in multipart import or inventory export requests and bundle export options. For collection export links append `?preview=1`. Preview responses provide counts or file sizes without returning material. Submit again without preview to commit or download. Actual cryptographic imports return numeric `created`, `reused`, `bundles` and `skipped` counts. Configure owner, groups and comments with separate object edits. Object transfers omit links and plugin versions. The normal resource API continues to expose authorized relationships.
