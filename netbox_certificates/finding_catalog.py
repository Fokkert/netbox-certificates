"""Exact alert conditions, grouped by the categories emitted by the scanner."""
CONDITIONS = {
    "validity": {
        "CERT_EXPIRING": "Expiring Certificate",
        "CERT_EXPIRED": "Expired Certificate",
        "CERT_NOT_YET_VALID": "Certificate Not Yet Valid",
    },
    "revocation": {
        "CERT_REVOCATION_REVOKED": "Revoked Certificate",
        "CERT_REVOCATION_STALE": "Stale Revocation Response",
        "CERT_REVOCATION_UNKNOWN": "Unknown Revocation Status",
        "CERT_REVOCATION_ERROR": "Revocation Check Failed",
    },
    "service": {
        "SERVICE_CERTIFICATE_MISMATCH": "Unexpected Certificate on Service",
        "SERVICE_CERTIFICATE_CHECK_FAILED": "Service Certificate Check Failed",
        "SERVICE_WITHOUT_CERTIFICATE": "Service Without a Certificate",
        "SERVICE_NAME_NOT_COVERED": "Service Name Missing from Certificate",
        "NON_WILDCARD_CERT_REUSED_ACROSS_SERVICES": "Non-Wildcard Certificate Used by Multiple Services",
        "SINGLE_HOST_CERT_SHARED_ACROSS_SERVICES": "Single-Host Certificate Shared by Multiple Services",
    },
    "relationship": {
        "BUNDLE_INCOMPLETE": "Partial Bundle",
        "BUNDLE_PUBLIC_KEY_MISMATCH": "Mismatched Public Keys in Bundle",
        "ORPHAN_CSR": "Unassigned CSR Without a Matching Key or Certificate",
        "ORPHAN_PRIVATE_KEY": "Unassigned Private Key Without a Matching Certificate",
        "SERVICE_CERTIFICATE_KEY_MISMATCH": "Service Certificate and Private Key Mismatch",
        "SERVICE_CERTIFICATE_CSR_MISMATCH": "Service Certificate and CSR Mismatch",
        "SERVICE_PRIVATE_KEY_CSR_MISMATCH": "Service Private Key and CSR Mismatch",
    },
    "chain": {
        "AMBIGUOUS_ISSUER": "Multiple Possible Issuers",
        "CERTIFICATE_CHAIN_DEPTH_LIMIT": "Certificate Chain Depth Limit Reached",
        "CERTIFICATE_CHAIN_LOOP": "Certificate Chain Loop",
        "EXPIRED_ISSUER": "Expired Issuer Certificate",
        "INVALID_PARENT_SIGNATURE": "Invalid Issuer Signature",
        "INVALID_ROOT_SELF_SIGNATURE": "Invalid Root Self-Signature",
        "ISSUER_NOT_CA": "Issuer Is Not a CA",
        "ISSUER_NOT_YET_VALID": "Issuer Certificate Not Yet Valid",
        "MISSING_ISSUER_RELATIONSHIP": "Missing Issuer Certificate",
        "UNRESOLVED_ROOT_CA": "Unresolved Root CA",
    },
    "security": {
        "DEPRECATED_DSA_PRIVATE_KEY": "Deprecated DSA Private Key",
        "PRIVATE_KEY_REUSED_ACROSS_ACTIVE_CERTIFICATES": "Private Key Shared by Active Certificates",
        "PRIVATE_KEY_REUSED_ACROSS_SERVICES": "Private Key Shared by Services",
        "WEAK_CSR_SIGNATURE_ALGORITHM": "Weak CSR Signature Algorithm",
        "WEAK_SIGNATURE_ALGORITHM": "Weak Certificate Signature Algorithm",
        "WEAK_EC_CERTIFICATE": "Weak EC Certificate Key",
        "WEAK_EC_CSR": "Weak EC CSR Key",
        "WEAK_EC_PRIVATE_KEY": "Weak EC Private Key",
        "WEAK_RSA_CERTIFICATE": "Weak RSA Certificate Key",
        "WEAK_RSA_CSR": "Weak RSA CSR Key",
        "WEAK_RSA_PRIVATE_KEY": "Weak RSA Private Key",
    },
    "duplicate": {
        "DUPLICATE_BUNDLE": "Duplicate Bundle",
        "DUPLICATE_CERTIFICATE": "Duplicate Certificate",
        "DUPLICATE_CSR": "Duplicate CSR",
        "DUPLICATE_PRIVATE_KEY": "Duplicate Private Key",
    },
    "configuration": {"CERTIFICATE_SETTINGS_VIOLATION": "Certificate or CSR Fails Configured Requirements"},
}
FINDING_CATEGORIES = list(CONDITIONS)
FINDING_LABELS = {code: title for group in CONDITIONS.values() for code, title in group.items()}
FINDING_CODES = list(FINDING_LABELS)
CORE_CODES = frozenset({
    *CONDITIONS["validity"], *CONDITIONS["revocation"],
    "WEAK_SIGNATURE_ALGORITHM", "WEAK_RSA_CERTIFICATE", "WEAK_EC_CERTIFICATE",
    "WEAK_RSA_PRIVATE_KEY", "WEAK_EC_PRIVATE_KEY", "DEPRECATED_DSA_PRIVATE_KEY",
    "BUNDLE_PUBLIC_KEY_MISMATCH", "SERVICE_CERTIFICATE_KEY_MISMATCH",
    "SERVICE_NAME_NOT_COVERED", "SERVICE_CERTIFICATE_CHECK_FAILED", "SERVICE_CERTIFICATE_MISMATCH",
})
LIVE_CODES = {"SERVICE_CERTIFICATE_MISMATCH", "SERVICE_CERTIFICATE_CHECK_FAILED"}


def monitored_findings(queryset, settings):
    return queryset if settings.extended_checks else queryset.filter(code__in=CORE_CODES)


DEFAULT_CONDITIONS = ["CERT_EXPIRING", "CERT_EXPIRED"]


def condition_choices():
    """Group triggers by affected object and flag checks that require extended scanning."""
    choices = {}
    for code, label in FINDING_LABELS.items():
        if code.startswith("SERVICE_") or code == "PRIVATE_KEY_REUSED_ACROSS_SERVICES":
            target = "Services"
        elif code.startswith("BUNDLE_") or code == "DUPLICATE_BUNDLE":
            target = "Bundles"
        elif code == "CERTIFICATE_SETTINGS_VIOLATION":
            target = "Certificates and CSRs"
        elif "PRIVATE_KEY" in code:
            target = "Private keys"
        elif "CSR" in code:
            target = "CSRs"
        else:
            target = "Certificates"
        if code not in CORE_CODES:
            label += " (extended)"
        choices.setdefault(target, []).append((code, label))
    return list(choices.items())


def selected_codes(rule):
    return [
        code for category, group in CONDITIONS.items() if not rule.categories or category in rule.categories
        for code in group if not rule.finding_codes or code in rule.finding_codes
    ]


def condition_names(codes):
    return ", ".join(FINDING_LABELS[code] for code in codes)


def rule_title(codes):
    names = condition_names(codes)
    if len(names) <= 120:
        return names
    return f"{FINDING_LABELS[codes[0]]} (+{len(codes) - 1} more)"


def trigger_summary(rule):
    codes = selected_codes(rule)
    if not codes:
        return "No matching conditions"
    if len(codes) == len(FINDING_CODES):
        return "All findings"
    return condition_names(codes)
