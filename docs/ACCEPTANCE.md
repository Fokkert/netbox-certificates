# Specification acceptance tracker

This tracker distinguishes implemented code from fully verified behavior.
The current distribution is a development preview; the publishing gate is closed.

Implemented and under regression validation:

- Independent app, URLs, permissions, schema and distribution; no legacy migration code.
- Preserved import/export, groups, services, key storage and CSR generation foundation.
- Stable certificate-based bundle identity and serialized reconciliation.
- Logical manual CAs and verified association; template CRUD and generation defaults.
- Requested contacts, lifecycle and parsed extension metadata.
- CRL/OCSP verification, optional scheduling, history and disabled defaults.
- Additional service URL opt-in and per-URL history.
- Mattermost attachment transport; common encryption/keyring and rotation command.
- Central destination validation, pinned network connections and restricted redirects.
- Monitoring inheritance, categorized settings, history views and secret-safe snapshots.
- CI matrix and gated PyPI trusted publishing workflow.

Outstanding acceptance work (must not be represented as complete):

- Full framework matrix and schema parity across host/dependency versions.
- Complete native object tabs, conditional rendering, requested selectors/bulk/filter UX,
  expanded overview panels and interactive template prefill.
- Full revocation fixture matrix, fallback methods, concurrent cache/download dedup,
  delegated responder authorization edge cases and verified recovery transitions.
- Native custom operational Event Rule dispatch/action integration across all event families.
- Durable denied-operation audit and administrative settings audit for all entry points.
- Complete per-check monitoring gating, retry/concurrent alert claims, retention controls.
- Concurrency, coexistence, query budgets/performance measurements and visual/browser review.

Excluded deliberately: issuer AIA retrieval, renewal workflows, trust stores,
policy/profile objects, CA issuance automation, reference-only keys, standalone
object-link inventory, migration center and production transfer scripts.
