# Compatibility

| NetBox | Python CI | Verified result |
|---|---|---|
| 4.5.9 | 3.12 | Installation, migrations, schema parity and integration tests passed |
| 4.5.10 | 3.12 | Installation, migrations, schema parity and integration tests passed |
| 4.6.10 | 3.13 | Installation, migrations, schema parity and integration tests passed |
| 4.7.6 | 3.13 | Installation, migrations, schema parity and integration tests passed |

[Verified UI implementation matrix](https://github.com/Fokkert/netbox-certificates/actions/runs/47357550466).
See [VALIDATION.md](VALIDATION.md) for counts and limits. Other host versions have
not been tested. The new schema depends only on baseline NetBox migrations. Version 2.0 replaces
the legacy plugin; it does not support coexistence or an in-place legacy schema upgrade.
Version 2.1.0 upgrades existing 2.0.0 installations in place.

The native custom notification-channel Event Rule action is available on hosts that
expose the plugin action registry. Earlier supported hosts can consume the same
operational events through built-in webhook, notification and script actions.
Background bulk API writes are disabled to prevent sensitive request bodies being
persisted in asynchronous jobs. GraphQL query names use `ncm_`; type names use `NCM`.
