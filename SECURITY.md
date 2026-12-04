# Security

Private keys, preserved private archives, SMTP passwords, webhook credentials and
Mattermost tokens are encrypted with the configured Fernet keyring. Store the active
key outside Git and back it up separately from the database. Public certificate and
CSR material is not secret; access to its downloads still uses explicit permissions.

## Rotation

Add the new active `encryption_key` and retain old keys in `previous_encryption_keys`.
Back up the database and all keys before running:

```shell
python manage.py rotate_certificate_encryption
python manage.py rotate_certificate_encryption --apply
```

The first command verifies without writing. The second locks, decrypts, rotates and
verifies each protected object before committing it. A failure stops processing;
retain all keys and rerun after fixing configuration. Completed rows are safe to
process again. Remove old keys only after successful verification and a backup
restore test. Rotation records contain object identifiers and outcomes, never keys.

## Access and audit

Private material, ciphertext and channel credentials are excluded from ordinary
REST/GraphQL metadata, search, changelog snapshots and operational event payloads.
Sensitive operations require explicit NetBox permissions; API operations also enforce
writable-token rules. Authenticated denied requests and failed key reads are audited.
Request audit writes occur after view transactions, so a failed export cannot roll
back its audit record. Audit persistence failure prevents the response being served.

NetBox background API mutations are disabled for this plugin. Plugin Event Rules
omit HTTP requests and uploaded form bodies from queued jobs. Settings audit records
contain changed field names, actor and time rather than values. Service/revocation
history has configurable retention; zero retains everything. Key/settings audit
history is retained indefinitely. Authorized material exports contain plaintext keys
and must be handled as secrets by their recipients.

## Outbound connections

CRL, OCSP, service, webhook, Mattermost and SMTP destinations share a policy that
checks all DNS answers and pins connections to a validated address. Private networks
require explicit administrator allowlisting. Link-local/metadata destinations remain
blocked. HTTP redirects and ambient proxies are not followed. HTTP responses have
size limits and a connection deadline, including slow header/body responses.

TLS verification is on by default for notification transports. Live Service checks
compare certificate fingerprints independently of trust and hostname validation.
They do not certify that an endpoint is trusted. CRL/OCSP checks are off by default;
responses require a locally stored issuer and verified signatures/freshness. Unsupported
CRL scope or unverifiable evidence produces an error finding, never a good result.
Issuer AIA retrieval is not implemented.

## Reporting

Use the repository's private vulnerability reporting facility to report suspected
security defects. Do not include production private keys, passwords or tokens.
