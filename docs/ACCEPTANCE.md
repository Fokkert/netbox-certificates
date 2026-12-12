# Acceptance checklist

Use a disposable NetBox instance with PostgreSQL, Redis and synthetic inventory.

1. Install the package, run migrations and confirm that Django detects no pending model migrations.
2. Import a certificate, key and CSR. Verify issuer and bundle associations. Check that invalid input rolls back the batch.
3. Review inventory actions with privileged and restricted accounts. Confirm that ordinary object views never display private key material.
4. Run a health scan, inspect finding evidence and verify exact alert matching using test destinations.
5. Check object and administration pages on narrow and wide screens in both NetBox themes.
6. Run the standalone and NetBox suites. Build and inspect the Python distributions before publication.
