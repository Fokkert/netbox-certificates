# Security

Private keys, preserved private archives, SMTP passwords, webhook credentials and
Mattermost tokens are encrypted with the configured Fernet keyring. Store the active
key outside Git and back it up separately from the database. Public certificate and
CSR material is not secret; access to its downloads still uses explicit permissions.

## Rotation

Stop NetBox and its workers for a maintenance window, back up the database and
current encryption key, and save that old key in an owner-readable file (mode 600).
Set the new `encryption_key` in configuration. Do not configure previous keys there.
With services still stopped, run:

```shell
python manage.py rotate_certificate_encryption --previous-key-file /secure/old-key
python manage.py rotate_certificate_encryption --previous-key-file /secure/old-key --apply
python manage.py rotate_certificate_encryption
```

The first command verifies without writing. The second locks, decrypts, rotates and
verifies each protected object before committing it. The final command verifies using
only the new configured key. Restart services only after every object verifies.
On failure, retain both keys and complete rotation before resuming service; partially
rotated rows may need either key. Completed rows are safe to process again. Keep old
keys with historical backups and remove the temporary file after verification. Keys
are never written to audit records or supplied as command-line argument values.

## Access and audit

Private material, ciphertext and channel credentials are excluded from ordinary
REST/GraphQL metadata, search, object history snapshots and operational event payloads.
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

CRL, OCSP, service, webhook, Mattermost and SMTP destinations check all DNS answers
and pin connections to a validated address. Private networks are reachable without
an allowlist. There is no configurable network policy. Link-local/metadata destinations remain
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
