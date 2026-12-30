"""One resolver for check and notification inheritance, including hard stops."""
from contextvars import ContextVar
from functools import wraps

_settings = ContextVar("ncm_monitoring_settings", default=None)


def monitoring_snapshot(function):
    """Use one consistent settings snapshot for a background evaluation."""
    @wraps(function)
    def wrapped(*args, **kwargs):
        token = _settings.set(current_settings())
        try:
            return function(*args, **kwargs)
        finally:
            _settings.reset(token)
    return wrapped

CHECKS = frozenset({"expiration", "chain", "cryptography", "compliance", "key_reuse", "service", "crl", "ocsp", "bundle"})


def effective(*, master=True, default=False, override="inherit"):
    if override not in {"inherit", "enabled", "disabled"}:
        raise ValueError("Invalid monitoring override")
    return bool(master and (default if override == "inherit" else override == "enabled"))


def enabled(obj, check, *, notifications=False, settings=None):
    if settings is None:
        settings = current_settings()
    defaults = getattr(settings, "monitoring_defaults", {}) or {}
    field = "notification_overrides" if notifications else "monitoring_overrides"
    master = getattr(settings, "notifications_enabled" if notifications else "monitoring_enabled", True)
    if check in {"chain", "key_reuse", "compliance"}:
        master = master and getattr(settings, "extended_checks", False)
    if getattr(getattr(obj, "_meta", None), "model_name", None) == "csr":
        master = master and settings.extended_checks
    if check in {"crl", "ocsp"}:
        master = master and getattr(settings, "revocation_enabled", False)
    if check == "service":
        master = master and getattr(obj, "enabled", True)
    default = defaults.get(("notify_" if notifications else "") + check, check not in {"crl", "ocsp"})
    return effective(master=master, default=default, override=getattr(obj, field, {}).get(check, "inherit"))


def current_settings():
    from ..operational_models import AlertSettings
    return _settings.get() or AlertSettings.objects.filter(pk=1).first() or AlertSettings()


def switches():
    settings = current_settings()
    return {"enabled":settings.monitoring_enabled, "notifications_enabled":settings.notifications_enabled,
            "revocation_enabled":settings.revocation_enabled}
