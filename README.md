# NetBox Certificates

Manage TLS certificates, signing requests, keys and service assignments in NetBox. Track renewals, compare deployed certificates with inventory and send alerts by email, webhook or Mattermost.

**[Install](docs/INSTALL.md) · [Upgrade](UPGRADE.md) · [Operator guide](docs/GUIDE.md) · [Permissions](docs/PERMISSIONS.md) · [API](docs/API.md)**

## Compatibility matrix

| Plugin | NetBox | Python |
| --- | --- | --- |
| 2.8.1 | 4.5.9 through 4.7.6 | 3.12 or 3.13, subject to the installed NetBox version |

The plugin uses the NetBox database and RQ worker. Check [compatibility and data interchange](COMPATIBILITY.md) before moving an inventory.

## Getting started

1. Follow the [installation guide](docs/INSTALL.md) and back up the encryption key separately from the database.
2. Grant **Certificate → view_plugin** and the required [object permissions](docs/PERMISSIONS.md).
3. Open **SSL Certificates → Import Objects** and upload a certificate. You can monitor certificates without storing private keys.
4. Check **Overview**, run a [health scan](docs/HEALTH-AND-VALIDITY.md) and configure [alert delivery](docs/ALERTS.md).

## Documentation

| Task | Guides |
| --- | --- |
| Work with inventory | [Browse the plugin](docs/GUIDE.md) · [Manage objects](docs/INVENTORY.md) · [Generate a CSR](docs/CSR.md) · [Services](docs/SERVICES.md) |
| Move data | [Imports](docs/IMPORTS.md) · [Exports](docs/EXPORTS.md) · [Bulk operations](docs/BULK_OPERATIONS.md) · [Backup and restore](docs/BACKUPS.md) |
| Operate the plugin | [Settings](docs/PREFERENCES.md) · [Requirements](docs/POLICIES.md) · [Logs](docs/LOGS.md) · [Security and key rotation](SECURITY.md) |
| Maintain the project | [Contributing](CONTRIBUTING.md) · [Publishing](docs/PUBLISHING.md) · [Uninstall](docs/UNINSTALL.md) |

## AI Disclosure

This plugin was created using AI under the maintainer’s direction. It is provided **as is, without warranty**. To the extent permitted by law and the [Apache-2.0 license](LICENSE), the maintainer and contributors accept no responsibility for losses or damage arising from its use. You are responsible for evaluating the code, managing deployment and protecting your data.

See the [full disclosure](AI_ASSISTANCE.md) and [attribution notices](NOTICE).
