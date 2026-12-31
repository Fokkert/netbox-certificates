"""Only object properties cross the archive boundary. Never traverse relations."""
FIELDS = {
    "service": ("name", "status", "service_type", "other_type", "deployment", "environment",
                "protocol", "primary_url", "additional_urls", "hostname", "port", "sni_name",
                "criticality", "enabled", "certificate_check_enabled", "check_additional_urls"),
    "artifactgroup": ("name", "group_type"),
    "healthfinding": ("code", "category", "severity", "status", "occurrence_count"),
    "objectlink": ("relationship", "enabled", "automatic"),
    "alertchannel": ("name", "channel_type", "enabled", "retry_attempts", "retry_backoff_seconds"),
    "alertrule": ("name", "enabled", "finding_codes", "severities", "statuses", "cooldown_minutes",
                  "repeat_minutes", "notify_on_recovery"),
    "alertevent": ("status", "attempt_count"),
}


def serialize_object(obj, user=None):
    kind = obj._meta.model_name
    return {kind: {name: getattr(obj, name) for name in FIELDS[kind] if hasattr(obj, name)}}
