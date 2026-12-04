"""Labels, descriptions and groups for the operator-facing settings pages."""
CATEGORIES = {
    "general": ("Display & imports", ("import_chain_default", "preserve_archive_default", "vault_findings_per_page", "vault_expiration_limit", "vault_show_expiration", "vault_show_assignments", "vault_show_evidence")),
    "certificates": ("Certificate expiration", ("expiration_warning_days",)),
    "csr": ("CSR generation", ("csr_rsa_bits",)),
    "services": ("Service checks", ("service_checks_enabled",)),
    "revocation": ("Revocation checks", ("revocation_enabled", "revocation_interval_hours", "revocation_scope", "revocation_strategy")),
    "health": ("Certificate health", ("monitoring_enabled", "minimum_rsa_bits", "require_san", "allow_wildcards", "forbid_key_reuse", "max_validity_days")),
    "notifications": ("Notifications", ("notifications_enabled",)),
    "background": ("Schedules & history", ("health_scan_enabled", "health_scan_interval_minutes", "alert_interval_minutes", "service_retention_days", "revocation_retention_days")),
}
DESCRIPTIONS = {
    "general": "Choose what Overview shows and the defaults used when importing files.",
    "certificates": "Choose how far ahead certificates appear in expiration findings.",
    "csr": "Choose the default key size for newly generated certificate signing requests.",
    "services": "Compare certificates served by your endpoints with the certificates in NetBox.",
    "revocation": "Check whether issuing authorities have revoked your certificates using CRL or OCSP.",
    "health": "Enable certificate checks and set the requirements they should evaluate.",
    "notifications": "Control alert delivery and configure email, webhooks, channels and rules.",
    "background": "Choose how often jobs run and how long check history is kept.",
}
GROUPS = {
    "general": (("Overview", ("vault_findings_per_page", "vault_expiration_limit", "vault_show_expiration", "vault_show_assignments", "vault_show_evidence")), ("Import defaults", ("import_chain_default", "preserve_archive_default"))),
    "health": (("Enable checks", ("monitoring_enabled",)), ("Certificate requirements", ("minimum_rsa_bits", "require_san", "allow_wildcards", "forbid_key_reuse", "max_validity_days"))),
    "revocation": (("Enable revocation checks", ("revocation_enabled",)), ("Scope and methods", ("revocation_scope", "revocation_strategy", "revocation_interval_hours"))),
    "background": (("Scheduled jobs", ("health_scan_enabled", "health_scan_interval_minutes", "alert_interval_minutes")), ("History retention", ("service_retention_days", "revocation_retention_days"))),
}
FIELD_TEXT = {
    "monitoring_enabled": ("Enable certificate health checks", "Master switch for all certificate checks. When off, per-object overrides cannot enable a check."),
    "notifications_enabled": ("Enable notification delivery", "Master switch for automated alert delivery. Configure recipients and delivery methods below."),
    "minimum_rsa_bits": ("Minimum acceptable RSA key size", "Smaller RSA keys generate a health finding. This does not change existing keys."),
    "csr_rsa_bits": ("Default RSA key size", "Used when generating a new RSA key for a CSR. You can choose a different size on the generation page."),
    "service_checks_enabled": ("Enable live service certificate checks", "Also enable Check live certificate on each Service. Checks run with scheduled health scans when certificate health checks are enabled."),
    "revocation_enabled": ("Enable revocation checks", "Allow CRL and OCSP checks. Certificate health checks must also be enabled; select the default methods below."),
    "revocation_scope": ("Certificates to check", "All includes expired certificates; Valid includes currently valid certificates; In use includes certificates with the In use lifecycle status."),
    "revocation_strategy": ("Method order", "Choose both enabled methods, one method, or a preferred method with fallback."),
    "revocation_interval_hours": ("Minimum hours between checks", "A certificate is checked again after this interval. Scheduled health scans dispatch due checks."),
    "require_san": ("Require subject alternative names (SANs)", "Report certificates and CSRs that have no SAN entries."),
    "allow_wildcards": ("Allow wildcard names", "When off, names such as *.example.com generate a health finding."),
    "forbid_key_reuse": ("Report reused private keys", "Report the same key being used by multiple active certificates or services."),
    "max_validity_days": ("Maximum certificate lifetime (days)", "Leave blank to allow any lifetime. This checks the interval between a certificate's start and expiry dates."),
    "service_retention_days": ("Keep service check history (days)", "Older service check records are removed by background cleanup. Use 0 to keep all records."),
    "revocation_retention_days": ("Keep revocation check history (days)", "Older revocation check records are removed by background cleanup. Use 0 to keep all records."),
}
CHECK_TEXT = {
    "expiration": ("Expiration", "Expired, expiring and not-yet-valid certificates."),
    "chain": ("Certificate chains", "Missing issuers, invalid signatures and chain problems."),
    "cryptography": ("Key and signature strength", "Weak keys and signature algorithms."),
    "compliance": ("Certificate requirements", "SANs, wildcard names and certificate lifetime."),
    "key_reuse": ("Key reuse", "Keys shared across certificates or services."),
    "service": ("Services", "Service relationships and enabled live certificate checks."),
    "bundle": ("Bundles", "Missing or mismatched bundle components."),
    "crl": ("CRL", "Download and verify the authority's certificate revocation list."),
    "ocsp": ("OCSP", "Ask the authority's online responder for certificate status."),
}
