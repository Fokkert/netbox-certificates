# NetBox Certificates

NetBox Certificates helps operators answer three questions about an SSL/TLS certificate. Where is it deployed? Who is responsible for it? When does it need attention?

The plugin adds **SSL Certificates** to NetBox. Start with a public certificate, associate it with a service, and run a health scan. You can track expiry and deployment without storing a private key.

## Features

- Maintain an inventory of certificates, issuing authorities, signing requests, keys and bundles.
- Generate CSRs from reusable templates and record requester contacts.
- Compare live service certificates with the inventory and investigate unexpected changes.
- Route findings to the teams responsible for renewal or remediation.

## Installation

The current test target is **NetBox 4.7.6**. Check [compatibility](COMPATIBILITY.md) and [validation](VALIDATION.md) before deployment. See the [installation and upgrade guide](UPGRADE.md) for configuration, verification and rollback.

For an existing 2.x installation, keep the same database and encryption key. Install the package in NetBox’s virtual environment and update its pin in `local_requirements.txt`.

```sh
/opt/netbox/venv/bin/python -m pip install --upgrade netbox-certificates==2.4.0
```

The Python plugin name is `netbox_certificates`. The only required configuration value is `encryption_key`. Complete the [setup steps](UPGRADE.md) before starting NetBox. If your installation uses `netbox-certificates-plugin`, follow the [replacement guide](docs/REPLACEMENT.md) first. Both distributions use the same application name.

## Services

1. Open **General → Import Objects** and upload a certificate or chain. Check the names, issuer and validity dates on the certificate record.
2. Open **Inventory → Services**, add the endpoint and assign the expected certificate or bundle.
3. For a live comparison, enable **Service checks** in **Administration → Settings** and **Check live certificate** on the service. Run a scan and inspect the result in **Administration → Logs**.

The comparison checks the certificate fingerprint. A match alone does not establish hostname validity or trust. See [Services](docs/SERVICES.md) for SNI, additional endpoints and troubleshooting.

## Health findings

Use **Overview** to prioritize upcoming expirations and open findings. Open **Logs → Health findings** to investigate evidence, run a scan or change a finding’s status. Set organization-wide defaults in **Settings**. After saving an object, use its **Monitoring** and **Notifications** tabs to customize which checks run and which findings can trigger alerts.

To send alerts, [configure a destination and test delivery](docs/ALERTS.md), then attach the channel to a rule. Keep the NetBox RQ worker running for scheduled checks and notifications.

## Security

Private keys and delivery credentials are encrypted with Fernet. Keep a recoverable copy of the encryption key separate from the database backup. Limit who can import material, export keys and configure outbound connections. See [security guidance](SECURITY.md) and [permissions](docs/PERMISSIONS.md).

## Documentation

| Task | Guide |
| --- | --- |
| Understand records and relationships | [Inventory](docs/MODELS.md) · [Services](docs/SERVICES.md) |
| Move data | [Imports](docs/IMPORTS.md) · [Exports](docs/EXPORTS.md) · [Backups](docs/BACKUPS.md) |
| Operate the plugin | [Settings](docs/PREFERENCES.md) · [Health](docs/HEALTH-AND-VALIDITY.md) · [Alerts](docs/ALERTS.md) |
| Integrate or contribute | [API](docs/API.md) · [Contributing](CONTRIBUTING.md) · [Releases](CHANGELOG.md) |

## AI Disclosure

This plugin was created using AI under the maintainer’s direction. It is provided **as is, without warranty**. To the extent permitted by law and the [Apache-2.0 license](LICENSE), the maintainer and contributors accept no responsibility for losses or damage arising from its use. You are responsible for evaluating the code, testing it in your environment and protecting your data.

See the [full disclosure](AI_ASSISTANCE.md) and [attribution notices](NOTICE).
