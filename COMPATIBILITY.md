# Compatibility

| NetBox | Python CI | Status |
|---|---|---|
| 4.5.9 | 3.12 | Target; matrix verification in progress |
| 4.5.10 | 3.12 | Target; matrix verification in progress |
| 4.6.10 | 3.13 | Target; matrix verification in progress |
| 4.7.6 | 3.13 | Local fresh migrations and application check passed; regressions in progress |

No support is claimed for untested versions. See VALIDATION.md for executed checks.
The initial migration depends only on baseline host migrations, not the legacy plugin.
Background bulk writes are explicitly disabled for plugin REST viewsets, protecting
material and credential inputs from asynchronous job request-body persistence.
