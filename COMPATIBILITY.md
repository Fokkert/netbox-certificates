# Compatibility

| NetBox | Python CI | Status |
|---|---|---|
| 4.5.9 | 3.12 | CI installation, migrations, schema parity and 74 integration tests passed |
| 4.5.10 | 3.12 | CI installation, migrations, schema parity and 74 integration tests passed |
| 4.6.10 | 3.13 | CI installation, migrations, schema parity and 74 integration tests passed |
| 4.7.6 | 3.13 | CI installation, migrations, schema parity and 74 integration tests passed |

No support is claimed for untested versions. See VALIDATION.md for executed checks.
The initial migration depends only on baseline host migrations, not the legacy plugin.
Background bulk writes are explicitly disabled for plugin REST viewsets, protecting
material and credential inputs from asynchronous job request-body persistence.

Verified matrix run: https://github.com/Fokkert/netbox-certificates/actions/runs/47327320572
