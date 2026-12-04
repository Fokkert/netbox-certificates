# Acceptance evidence

The independent application implements the approved inventory, monitoring and security
scope. The final implementation matrix passed on 4 December 2026; the release
workflow repeats its checks before uploading to PyPI.

| Area | Implemented behavior and verification |
|---|---|
| Application identity | Requested netbox_certificates application name throughout imports, permissions, tables, URLs and assets; fresh migrations and a legacy-schema rejection check |
| Inventory | Logical manual CAs, CSR templates, Requested contacts, lifecycle/validity separation, sparse parsed metadata and native related tabs; real NetBox UI/API tests |
| Preservation | Transactional mixed imports, encrypted keys, CSR generation, material/metadata exports, groups and services; inherited regression suite retained |
| Bundles | Certificate identity distinguishes certificates sharing a key; transaction locks, repeat-import and concurrent reconciliation tests |
| Revocation | Signed CRL/OCSP fixtures, good/revoked/unknown/stale outcomes, delegated responders, local issuers, cache revalidation, bounded fallback and sticky revocation |
| Monitoring | Global defaults and object overrides, disabled-work checks, independent service URLs, finding observations and recovery, scheduled checks and retention |
| Notifications | Escaped HTML/text email and Mattermost attachments, encrypted credentials, bounded retries, cooldown, concurrent delivery claims and delivery history |
| Events/audit | Native operational events, version-compatible Event Rule actions, secret-safe snapshots, denied access audit, settings audit and rotation |
| Permissions | Native object permissions, scoped related tabs/FKs/M2M, generic relationship/finding visibility, sensitive-action and writable-token tests |
| Network | DNS/address policy, IP pinning, response limits/deadline and metadata blocking; deterministic unit tests and a real local trickling-server test |
| UI | Desktop browser checks for 20 pages; persisted monitoring/revocation/network settings and phone-width checks |
| Packaging | Wheel/sdist, Twine, namespace/data checks, dependency audit and gated PyPI OIDC publishing |

See [VALIDATION.md](../VALIDATION.md) for final counts, revision and CI evidence.
The tested query budgets cover group traversal, disabled checks and scan configuration
loading. They are not a benchmark of a production-sized PKI deployment.

External SMTP/Mattermost destinations, production secrets and real organizational CA
services are not available in the test environment. Transport payloads, errors and
permission behavior are tested with synthetic fixtures and mocked external endpoints.
No production deployment or legacy transfer has been performed.

Excluded deliberately: issuer AIA retrieval, renewal/issuance automation, trust stores,
policy/profile inventory, reference-only keys, standalone Object Link inventory,
migration center and production transfer scripts. Unsupported indirect/delta/partitioned
CRLs fail closed. Native custom channel actions require the host action registry;
earlier hosts can consume the same events using built-in Event Rule actions.
