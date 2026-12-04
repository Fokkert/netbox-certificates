# Certificate checks

This independent plugin has no Certificate Policy or Compliance Profile model.
Global checks live in Settings under Health & Compliance and Cryptography & Security:
minimum RSA size, optional maximum validity, required SAN (with a CA exemption),
wildcards and key reuse. Normal cryptographic and local-chain findings remain separate.
Monitoring and notification overrides are available on inventory objects.

Generation templates supply optional CSR defaults; they do not enforce issuance
policy or validate trust. The schema contains no legacy policy-transfer migrations.
