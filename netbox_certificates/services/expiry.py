import calendar
from datetime import timedelta
from django.utils import timezone
from netbox_certificates.constants import EXPIRY_CRITICAL_DAYS, EXPIRY_WARNING_DAYS


def validity_progress(certificate, now=None):
    """Only count time inside the validity interval, including for future certificates."""
    from .status import certificate_validity

    now = now or timezone.now()
    status = certificate_validity(certificate, now=now)
    if status == "invalid":
        return {"label": "Invalid dates", "percent": None}
    start, end = certificate.valid_from, certificate.valid_to
    remaining = max(timedelta(0), end - max(start, now))
    percent = round(100 * (remaining / (end - start)), 1)
    days = remaining.days
    if remaining and not days:
        duration = "<1 day"
    else:
        duration = "1 day" if days == 1 else f"{days} days"
    return {
        "label": status.replace("_", " ").title(),
        "duration": duration,
        "percent": percent,
        "color": {"expired": "danger", "expiring_soon": "warning", "not_yet_valid": "secondary"}.get(status, "success"),
    }


def remaining_seconds(certificate, now=None):
    now = now or timezone.now()
    if certificate.valid_to is None:
        return None
    return int((certificate.valid_to - now).total_seconds())


def remaining_days(certificate, now=None):
    seconds = remaining_seconds(certificate, now=now)
    if seconds is None:
        return None
    return int(seconds // 86400)


def expiry_state(certificate, now=None, *, warning_days=EXPIRY_WARNING_DAYS):
    now = now or timezone.now()
    days = remaining_days(certificate, now=now)
    if days is None:
        return {"level": "unknown", "days": None, "label": "Unknown"}
    remaining = certificate.valid_to - now
    if remaining <= timedelta(0):
        return {"level": "expired", "days": days, "label": "Expired"}
    if remaining <= timedelta(days=EXPIRY_CRITICAL_DAYS):
        return {"level": "critical", "days": days, "label": "Critical"}
    if remaining <= timedelta(days=warning_days):
        return {"level": "warning", "days": days, "label": "Warning"}
    return {"level": "healthy", "days": days, "label": "Healthy"}


def _replace_day_safely(value, *, year, month):
    day = min(value.day, calendar.monthrange(year, month)[1])
    return value.replace(year=year, month=month, day=day)


def alert_trigger_at(valid_to, unit, value):
    if valid_to is None or not unit or not value:
        return None
    value = int(value)
    if value <= 0:
        return None
    try:
        if unit == "year":
            return _replace_day_safely(valid_to, year=valid_to.year - value, month=valid_to.month)
        if unit == "month":
            total_months = valid_to.year * 12 + (valid_to.month - 1) - value
            year, month0 = divmod(total_months, 12)
            return _replace_day_safely(valid_to, year=year, month=month0 + 1)
        seconds = {"week": 604800, "day": 86400, "hour": 3600, "minute": 60, "second": 1}.get(unit)
        return valid_to - timedelta(seconds=value * seconds) if seconds else None
    except (OverflowError, ValueError):
        # A lead time reaching before year 1 is already due, not a failed scan.
        return valid_to.replace(year=1, month=1, day=1, hour=0, minute=0, second=0, microsecond=0)


def certificate_alert_due(certificate, now=None):
    trigger = alert_trigger_at(
        getattr(certificate, "valid_to", None),
        getattr(certificate, "trigger_unit", ""),
        getattr(certificate, "alert_trigger", None),
    )
    return trigger is not None and (now or timezone.now()) >= trigger
