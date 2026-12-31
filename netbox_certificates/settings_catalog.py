"""Settings grouped by operational purpose."""
GROUPS = {
    "general": (
        ("Overview", ("vault_show_expiration", "vault_expiration_limit", "vault_show_assignments")),
        ("Health findings log", ("vault_show_evidence", "vault_findings_per_page")),
        ("Imports and new requests", ("import_chain_default", "csr_rsa_bits")),
    ),
    "health": (
        ("Health scans", ("monitoring_enabled", "expiration_warning_days", "service_checks_enabled", "extended_checks")),
        ("Extended requirements", ("minimum_rsa_bits", "require_san", "allow_wildcards", "forbid_key_reuse", "max_validity_days")),
    ),
    "revocation": (
        ("Revocation policy", ("revocation_enabled", "revocation_scope", "revocation_strategy", "revocation_interval_hours")),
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
    "health": "Set the warning window, key strength and which checks run by default.",
    "revocation": "Select CRL and OCSP methods, scope and verification intervals.",
    "notifications": "Configure delivery, alert rules, scan intervals and history retention.",
}
ICONS = {
    "general": "tune", "health": "heart-pulse", "revocation": "shield-check-outline",
    "notifications": "bell-outline",
}
FIELD_TEXT = {
    "alert_interval_minutes": ("Evaluate alert rules", "How often the worker checks stored findings for notifications."),
    "health_scan_interval_minutes": ("Run health scans", "Scheduled scans include enabled service checks and due revocation checks."),
    "health_scan_enabled": ("Schedule health scans", "Manual scans remain available when scheduling is off."),
    "import_chain_default": ("Include certificate chains", "Preselect chain import when uploading certificates."),
    "vault_expiration_limit": ("Expiration list size", "Maximum number of upcoming expirations shown on Overview."),
    "expiration_warning_days": ("Expiration warning window (days)", "Used by Overview and health scans. Set the dashboard window on the widget and the alert trigger on each certificate."),
    "extended_checks": ("Run extended checks", "Also check issuers, policy, duplicates, reuse, incomplete inventory and CSRs. Existing findings stay in Logs when these checks are off."),
    "monitoring_enabled": ("Enable certificate health checks", "Master switch for all certificate checks. When off, per-object overrides cannot enable a check."),
    "notifications_enabled": ("Enable notification delivery", "Controls automatic delivery for all rules. Configure destinations in Alert Channels."),
    "minimum_rsa_bits": ("Minimum acceptable RSA key size", "Report certificates and CSRs with smaller RSA keys. Existing keys stay unchanged."),
    "csr_rsa_bits": ("Default RSA key size", "Used when generating a new RSA key for a CSR. You can choose a different size on the generation page."),
    "service_checks_enabled": ("Enable live service certificate checks", "Also enable Check live certificate on each Service. Checks run with scheduled health scans when certificate health checks are enabled."),
    "revocation_enabled": ("Enable revocation checks", "Requires health checks. Select the methods to use by default below."),
    "revocation_scope": ("Certificates to check", "All includes expired certificates. Valid checks current dates. In use follows the lifecycle status."),
    "revocation_strategy": ("Method order", "Choose both enabled methods, one method, or a preferred method with fallback."),
    "revocation_interval_hours": ("Minimum hours between checks", "A certificate is checked again after this interval. Scheduled health scans dispatch due checks."),
    "require_san": ("Require subject alternative names (SANs)", "Report end-entity certificates and CSRs that have no SAN entries."),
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
