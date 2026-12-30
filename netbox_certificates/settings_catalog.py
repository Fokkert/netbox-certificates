"""Settings grouped by operational purpose."""
GROUPS = {
    "general": (
        ("Overview", ("vault_findings_per_page", "vault_expiration_limit", "vault_show_expiration", "vault_show_assignments", "vault_show_evidence")),
        ("Import defaults", ("import_chain_default", "preserve_archive_default")),
        ("CSR generation", ("csr_rsa_bits",)),
    ),
    "health": (
        ("Monitoring", ("monitoring_enabled", "service_checks_enabled", "expiration_warning_days", "extended_checks")),
        ("Certificate requirements", ("minimum_rsa_bits", "require_san", "allow_wildcards", "forbid_key_reuse", "max_validity_days")),
    ),
    "revocation": (
        ("Enable revocation checks", ("revocation_enabled",)),
        ("Scope and methods", ("revocation_scope", "revocation_strategy", "revocation_interval_hours")),
    ),
    "notifications": (
        ("Delivery", ("notifications_enabled", "alert_interval_minutes")),
        ("Scheduled health scans", ("health_scan_enabled", "health_scan_interval_minutes")),
        ("History retention", ("service_retention_days", "revocation_retention_days")),
    ),
}
TITLES = {
    "general": "Overview, imports & CSRs",
    "health": "Monitoring & expiration",
    "revocation": "Revocation checks",
    "notifications": "Notifications & schedules",
}
CATEGORIES = {
    key: (TITLES[key], tuple(field for _, fields in sections for field in fields))
    for key, sections in GROUPS.items()
}
DESCRIPTIONS = {
    "general": "Configure the overview, file imports and default key size for new CSRs.",
    "health": "Core checks cover validity, weak certificates and keys, mismatched keys, service names and optional live TLS checks.",
    "revocation": "Select CRL and OCSP methods, scope and verification intervals.",
    "notifications": "Configure delivery, alert rules, scan intervals and history retention.",
}
FIELD_TEXT = {
    "expiration_warning_days": ("Expiration warning window (days)", "Show upcoming expirations this many days in advance. Each certificate has a separate notification trigger. New certificates default to 30 days."),
    "extended_checks": ("Run extended checks", "Also check issuers, policy, duplicates, reuse, incomplete inventory and CSRs. Existing findings stay in Logs when these checks are off."),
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
