"""One resolver for check and notification inheritance, including hard stops."""
from contextvars import ContextVar
from functools import wraps

_settings = ContextVar("ncm_monitoring_settings", default=None)


def monitoring_snapshot(function):
    """Use one consistent settings snapshot for a background evaluation."""
    @wraps(function)
    def wrapped(*args, **kwargs):
        from ..operational_models import AlertSettings
        token = _settings.set(AlertSettings.objects.filter(pk=1).first() or AlertSettings())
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
    from ..operational_models import AlertSettings
    if settings is None:
        settings = _settings.get()
    if settings is None:
        settings = AlertSettings.objects.filter(pk=1).first()
    defaults = getattr(settings, "monitoring_defaults", {}) or {}
    field = "notification_overrides" if notifications else "monitoring_overrides"
    master = getattr(settings, "notifications_enabled" if notifications else "monitoring_enabled", True)
    if notifications:
        master = master and getattr(settings, "notifications_enabled", True)
    if check in {"crl", "ocsp"}:
        master = master and getattr(settings, "revocation_enabled", False)
    if check == "service":
        master = master and (True if notifications else getattr(obj, "enabled", True))
    default = defaults.get(("notify_" if notifications else "") + check, check not in {"crl", "ocsp"})
    return effective(master=master, default=default, override=getattr(obj, field, {}).get(check, "inherit"))


def switches():
    from ..operational_models import AlertSettings
    settings = _settings.get() or AlertSettings.objects.filter(pk=1).first() or AlertSettings()
    return {"enabled":settings.monitoring_enabled, "notifications_enabled":settings.notifications_enabled,
            "revocation_enabled":settings.revocation_enabled}
