# Permissions for NetBox Certificates

Start with **Certificate → view_plugin** for everyone who should use the plugin. Then grant **View** for the records they need. Add each operation separately. A user who only needs expiry dates can stop after the first two grants.

[Set up access](#set-up-access) · [Common roles](#common-roles) · [Standard actions](#standard-actions) · [Downloads and signing](#downloads-and-signing) · [Imports](#imports-and-automatic-bundles) · [Monitoring and alerts](#monitoring-and-alerts) · [Reports](#report-exports) · [Troubleshooting](#troubleshooting)

## Set up access

Suppose a team needs to see all certificates and download only two private keys. Create a **NetBox user group** for the team. A Group inside SSL Certificates organizes inventory and has no effect on user access.

1. Go to **Admin → Permissions → Add**. Give the permission a descriptive name, enable it and select **Certificate** under the certificate plugin's object types.
2. Select **view_plugin**. If there is no checkbox for a custom action, enter its short name in **Additional actions**. Leave the four standard checkboxes clear for this first grant.
3. Under **Assignment**, select the team or individual users. Leave **Constraints** empty on this base grant and save. The base check applies to the plugin as a whole.
4. Add a second permission for the same team. Select **Certificate** and check **View**. Save it. At this point the team can open Overview and inspect certificates.
5. Add a third permission for **Private Key**. Check **View** and enter `download` under **Additional actions**. In **Constraints**, enter `{"pk__in": [12, 34]}` using the actual IDs of the permitted keys. Save it.
6. Sign in as an ordinary team member. Confirm both permitted records are visible. Check that a third key is unavailable. Use disposable test keys when verifying downloads.

Use a separate permission when the object type, audience or scope changes. To allow several additional actions on the same objects, enter comma-separated names such as `export,export_pfx`. NetBox applies the selected actions to **each** selected object type. Selecting Certificate and Private Key together with `download` can authorize both kinds of download.

**Use the short name.** For Private Key, enter `download`. The full internal permission is `netbox_certificates.download_privatekey`. For Certificate, `view_plugin` becomes `netbox_certificates.view_plugin_certificate`.

### How constraints combine

- NetBox combines grants for the same action with **OR**, including permissions inherited from groups. A second unrestricted grant can give the team access to every key. Review all memberships when a constraint appears ineffective.
- For a record-specific custom operation, the record must pass **both** its View scope and its action scope. If View covers keys 12 and 34 and download covers only 12, the user sees both and can download only 12.
- To let someone see all keys and download two, grant unrestricted View on Private Key and put the ID constraint on a separate `download` permission. To hide all other keys, use the combined grant from step 5.
- Apply constraints to the object being authorized. A Bundle ID and its Private Key ID are different. A constraint on the bundle does not grant access to its members.

See [NetBox object permissions](https://netboxlabs.com/docs/netbox/administration/permissions/) for constraint syntax. Active superusers have implicit access. Use an ordinary account to test delegated permissions.

## Common roles

Each row assumes **Certificate → view_plugin**. Combine rows for users with multiple responsibilities.

| Task | Additional grants |
| --- | --- |
| See certificate dates and the expiration widget | Certificate → View |
| Inspect service assignments | Service → View and View on the assigned certificates or bundles |
| Investigate findings | Health Finding → View and View on the affected and related records |
| Triage findings in the web UI | Investigator grants plus Health Finding → Change and the needed actions from `acknowledge,ignore,resolve` |
| Import a new standalone certificate | Certificate → View, Add. See [matching material](#imports-and-automatic-bundles) for additional checks |
| Generate a CSR with a new key | CSR, Private Key and Bundle → View, Add. Add Certificate Template → View when using a template |
| Sign a CSR with a stored key | CSR → View, Add. Private Key → View, `use`. Bundle → View and Add or Change as applicable. Include View on matching material |
| Download a private key | Private Key → View, `download` on the permitted keys |
| Export a bundle as PFX | Bundle → View, `export`, `export_pfx` and View plus `download` on every included member |
| Send a sample to a channel | Alert Channel → View, `test` |
| Review deliveries | Alert Event → View and View on the linked rule, channel, finding and the finding's referenced objects |

## Standard actions

| Action | What it allows |
| --- | --- |
| **View** (`view`) | List and inspect records in scope, including their visible relationships. Controls which inventory sections and data appear on Overview. Material downloads have separate checks. |
| **Add** (`add`) | Create records of the selected type through supported forms, imports or API operations. Created records must satisfy applicable Add constraints. |
| **Change** (`change`) | Edit supported fields on existing records. On monitored objects this includes changing local Monitoring and Notifications preferences. |
| **Delete** (`delete`) | Remove a record where deletion is supported. Deleting a finding can remove history and the scanner can detect the underlying problem again. |

These permissions apply separately to Certificate, Certificate Authority, Certificate Template, Private Key, CSR, Bundle, Group, Service, Object Link, Alert Channel and Alert Rule. Bulk operations also apply record constraints. Pair editing permissions with View for the web UI.

- **Certificate Authority** manages the authority record. Importing or downloading a CA certificate uses Certificate permissions. **Certificate Template** controls reusable CSR settings.
- **Group** controls inventory groups. Changing group membership can also require Change on each affected member. **Service** controls endpoint settings, including live checks and assignments.
- **Object Link** controls manual relationships. Both endpoints must be visible. The plugin maintains automatic cryptographic links. Leave internal Artifact Link permissions alone.
- **Health Finding** and **Alert Event** are generated records. There is no manual Add operation. Change supports editable metadata such as comments and tags. The finding status actions below have additional checks.
- **Alert Rule** editors control conditions and destinations. **Alert Channel** editors control where messages go. Limit these grants to trusted operators because scheduled delivery uses the saved configuration.

## Downloads and signing

| Object | Additional action | What it allows |
| --- | --- | --- |
| Certificate | `view_plugin` | Open the plugin, Overview and Logs. Individual records and log sections still require their own grants. Without this base action, ordinary users cannot access plugin pages or API operations. |
| Certificate | `download` | Retrieve certificate material, including CA certificates in scope, directly or in an authorized export. |
| CSR | `download` | Retrieve the signed certificate request. |
| Private Key | `use` | Have the server sign a CSR with a stored key. The signing operation keeps the key on the server. |
| Private Key | `download` | Receive the actual private key, directly or in an export. Anyone holding a copy can use it outside NetBox. Grant sparingly. |
| Bundle | `export` | Export a visible bundle once all member checks pass. |
| Bundle | `export_pfx` | Allow PKCS#12 (PFX) output **in addition to** `export`. All member checks still apply. |

A bundle containing a leaf certificate, two chain certificates, one key and one CSR requires View and `download` on all five records when the chain is included. If even one included member fails the check, the export is refused. When the chain is optional, omitting it removes the need for the extra chain records. A password on an archive does not bypass these checks.

## Imports and automatic bundles

**Import Objects** appears when the user has Add on at least one of Certificate, CSR or Private Key. **Generate CSR** requires CSR → Add to open. Completing the operation depends on the actual material.

1. Grant Add for every type being imported. Include Certificate when importing chain certificates. A mixed file can require several grants.
2. Grant View on matching certificates, keys and CSRs that the plugin needs to reuse or link. For CSR generation, also grant View on the selected template and matching records.
3. Grant Bundle → Add for a new automatic bundle. A new matching key and CSR in one upload create one bundle. Grant Bundle → Change when reconciling existing related bundles.
4. Use **Preview and validate** before importing. A preview exercises the permission checks and rolls back its writes. Proceeding checks the operation again. If any required operation is denied, the batch rolls back.

[Group and service restore](BACKUPS.md) and global Settings require a **superuser**. Report permissions do not grant restore access. Staff status alone is insufficient.

## Monitoring and alerts

| Object | Additional action | What it allows |
| --- | --- | --- |
| Certificate | `check_revocation` | Request a manual revocation check for a visible certificate. Enabled methods and monitoring settings still apply. |
| Health Finding | `run_healthscan` | Start a **global** scan. This can run enabled live service checks across the inventory. View permissions still limit which findings the operator can inspect. |
| Health Finding | `acknowledge` | Mark a finding as being handled. Rules that include acknowledged findings can still deliver alerts. |
| Health Finding | `ignore` | Mark an exception as ignored. Ignored findings are excluded from delivery. |
| Health Finding | `resolve` | Mark the current occurrence resolved. A later scan can reopen it if the problem persists. Eligible recovery rules can send a message. |
| Alert Channel | `test` | Send a real sample message to the configured destination. |
| Alert Rule | `test` | Evaluate the enabled rule against visible findings and send real messages to visible enabled channels. This can bypass the ordinary repeat delay. |

The web edit form and ordinary record updates require Change in addition to the relevant status action. The dedicated REST actions for acknowledging, ignoring or resolving a finding check View and the corresponding action. A rule test and a channel test have separate permissions. For a rule test, grant View on the rule, channels, findings and referenced objects.

### Who can see logs

Service check history follows **Service → View**. Revocation history follows **Certificate → View**. Private-key access history follows **Private Key → View**. A finding requires View on both the affected object and any related object. Delivery history checks the Alert Event and its linked rule, channel and finding. Global settings history is for superusers.

## Report exports

Grant **View** and `archive_export` separately on each type the user can export through the plugin's report tools. Native NetBox table exports are separate. These reports omit material, credentials and relationship assignments.

| Object | What `archive_export` allows |
| --- | --- |
| Group | Export group properties without members. |
| Service | Export service properties, including endpoint addresses. Treat these as internal data. |
| Object Link | Export a relationship report without transferable endpoint assignments. |
| Health Finding | Export a report of visible findings. |
| Alert Channel | Export channel properties with sensitive destination data omitted. |
| Alert Rule | Export rule properties without channel assignments. |
| Alert Event | Export delivery records in scope. |

## Troubleshooting

| Symptom | Check |
| --- | --- |
| The entire menu is missing | Confirm an active account, enabled grant, correct assignment and `view_plugin` on **Certificate**. |
| Overview opens but a list or widget is empty | Check View on that type, its constraints and the active filters. For findings, also check the affected and related records. |
| A key is visible but download fails | Check `download` on that exact Private Key. The `use` action authorizes CSR signing only. |
| A bundle export fails | Check both bundle actions for PFX and the permissions on each included member, especially chain certificates. |
| A preview is denied | Check Add for each type, View for matches and Add or Change for bundles. A preview can require the same rights as the final transfer. |
| The browser works but the REST API returns 403 | Check the token owner's grants. Mutations and sensitive operations including material downloads via GET require a **write-enabled NetBox API token**. A token cannot expand the owner's permissions. |
| A rule test sends nothing | Check the rule, channel, active conditions, notification settings and the tester's visibility of each linked record. For a connectivity test use the channel test. |

See [Imports](IMPORTS.md), [Exports](EXPORTS.md), [Logs](LOGS.md), [Alerts](ALERTS.md) and the [API guide](API.md) for the corresponding workflows.
