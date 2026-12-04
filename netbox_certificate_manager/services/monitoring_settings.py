"""One resolver for check and notification inheritance, including hard stops."""
CHECKS = frozenset({"expiration", "chain", "cryptography", "compliance", "key_reuse", "service", "crl", "ocsp", "bundle"})


def effective(*, master=True, default=False, override="inherit"):
    if override not in {"inherit", "enabled", "disabled"}:
        raise ValueError("Invalid monitoring override")
    return bool(master and (default if override == "inherit" else override == "enabled"))


def enabled(obj, check, *, notifications=False):
    from ..models_v1 import AlertSettings
    from netbox.plugins import get_plugin_config
    config = get_plugin_config("netbox_certificate_manager", "monitoring") or {}
    settings = AlertSettings.objects.filter(pk=1).first()
    defaults = getattr(settings, "monitoring_defaults", {}) or {}
    field = "notification_overrides" if notifications else "monitoring_overrides"
    master = config.get("notifications_enabled" if notifications else "enabled", True)
    if notifications:
        master = master and getattr(settings, "notifications_enabled", True)
    if check in {"crl", "ocsp"}:
        master = master and config.get("revocation_enabled", False)
    if check == "service":
        master = master and (True if notifications else getattr(obj, "enabled", True))
    default = defaults.get(("notify_" if notifications else "") + check, check not in {"crl", "ocsp"})
    return effective(master=master, default=default, override=getattr(obj, field, {}).get(check, "inherit"))
