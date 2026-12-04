"""Persist measured checks even when a later health-scan transaction fails."""
from contextvars import ContextVar
from datetime import timedelta
from functools import wraps

from django.utils import timezone

from ..activity import ServiceCheckRecord, RevocationCheckRecord

_checks = ContextVar("nbcert_check_records", default=None)


def _emit_checks(records):
    from ..operational_models import Service
    from .events import emit
    services = Service.objects.in_bulk({record.service_id for record in records})
    for record in records:
        service = services.get(record.service_id)
        if service is not None:
            emit("service_checked", service, outcome=record.result)


def record_check(**values):
    record = ServiceCheckRecord(**values)
    pending = _checks.get()
    if pending is None:
        record.save()
        _emit_checks([record])
    else:
        pending.append(record)


def capture_checks(function):
    @wraps(function)
    def wrapped(*args, **kwargs):
        records = []
        token = _checks.set(records)
        try:
            return function(*args, **kwargs)
        finally:
            _checks.reset(token)
            if records:
                ServiceCheckRecord.objects.bulk_create(records)
                _emit_checks(records)
    return wrapped


def prune_history(batch_size=1000):
    """Bound each cleanup transaction; zero days explicitly retains all records."""
    from ..operational_models import AlertSettings
    config = AlertSettings.objects.filter(pk=1).first() or AlertSettings()
    deleted = {}
    for model, days in ((ServiceCheckRecord, config.service_retention_days),
                        (RevocationCheckRecord, config.revocation_retention_days)):
        if days == 0:
            deleted[model._meta.model_name] = 0
            continue
        ids = list(model.objects.filter(created__lt=timezone.now()-timedelta(days=days))
                   .order_by("created").values_list("pk", flat=True)[:batch_size])
        deleted[model._meta.model_name] = model.objects.filter(pk__in=ids).delete()[0]
    return deleted
