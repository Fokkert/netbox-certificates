# Groups and services

Use the backup and restore buttons on the Groups or Services list for JSON or ZIP transfers. Review the [exported properties](EXPORTS.md) before sharing a file.

1. Select the group or service file. A mixed inventory archive can also be used. The UI processes the selected object type.
2. Choose **Preview and validate**. Check how many records would be created or updated.
3. Select **Proceed with import** or **Cancel**. Records match by name. Existing memberships, assignments, tags and owners remain unchanged. New objects start without links.
4. Assign related objects on the destination through their editors.

Legacy archives can be read across plugin versions. Any legacy relationship fields are ignored. Invalid fields, duplicate names and incompatible changes to an existing group type abort the batch.

A superuser with a write-enabled token can POST multipart `upload` to `/api/plugins/certificates/import-metadata/`. Use `preview=true` to validate. Optional `kind` selects `service` or `artifactgroup`. Omitting it processes both types.

For disaster recovery, back up the NetBox database, encryption key and configuration. Object transfers omit assignments, history and credentials.
