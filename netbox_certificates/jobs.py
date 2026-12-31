from datetime import datetime, timedelta
from time import monotonic

from django.core.management import call_command
from django.utils import timezone
from django.db.models import F, Q
from netbox.jobs import JobRunner, system_job
from rq import get_current_job

from .operational_models import AlertSettings
from .services.alerts import dispatch_alerts
from .services.health import refresh_health_findings
from .services.monitoring_settings import current_settings, monitoring_snapshot


def processing_due(last_success, interval_minutes, now):
    return last_success is None or now >= last_success + timedelta(minutes=interval_minutes)


@system_job(interval=5)
class CertificateHealthAndAlertJob(JobRunner):
    class Meta:
        name = "Certificate Health and Alert Processing"

    def run(self, *args, **kwargs):
        # Existing installations may still have a 15-minute recurring job. The
        # NetBox runner uses this interval to schedule its next execution.
        self.job.interval = 5
        config, _ = AlertSettings.objects.get_or_create(pk=1)
        now = timezone.now()
        result = {"health": None}
        # Refresh inexpensive stored validity state on every worker cycle.
        call_command("refresh_certificate_status", verbosity=0)
        if config.health_scan_enabled and processing_due(config.last_health_scan, config.health_scan_interval_minutes, now):
            result["health"] = refresh_health_findings()
            AlertSettings.objects.filter(pk=1).update(last_health_scan=timezone.now())
            self.logger.info("Health scan: %s active findings", result["health"]["active"])
        return result


@system_job(interval=5)
class CertificateAlertJob(JobRunner):
    class Meta:
        name = "Certificate Alert Delivery"

    def run(self, *args, **kwargs):
        config, _ = AlertSettings.objects.get_or_create(pk=1)
        result = {"alerts": None}
        if processing_due(config.last_alert_evaluation, config.alert_interval_minutes, timezone.now()):
            result["alerts"] = dispatch_alerts()
            AlertSettings.objects.filter(pk=1).update(last_alert_evaluation=timezone.now())
            self.logger.info("Alerts: %s", result["alerts"])
        return result


@system_job(interval=60)
class CertificateHistoryRetentionJob(JobRunner):
    class Meta:
        name = "Certificate History Retention"

    def run(self, *args, **kwargs):
        from .services.activity import prune_history
        return prune_history()


def due_revocations(queryset, config, *, as_of=None):
    cutoff = (as_of or timezone.now()) - timedelta(hours=max(1, config.revocation_interval_hours))
    certificates = queryset.filter(Q(revocation_checked_at__isnull=True) | Q(revocation_checked_at__lte=cutoff))
    eligible = Q(pk__in=[])
    for method in ((config.revocation_strategy,) if config.revocation_strategy in {"crl", "ocsp"} else ("crl", "ocsp")):
        local = "monitoring_overrides__" + method
        method_enabled = Q(**{local: "enabled"})
        if config.monitoring_defaults.get(method, False):
            method_enabled |= Q(**{local: "inherit"}) | ~Q(monitoring_overrides__has_key=method)
        eligible |= method_enabled
    certificates = certificates.filter(eligible)
    if config.revocation_scope == "valid":
        certificates = certificates.filter(valid_from__lte=timezone.now(), valid_to__gte=timezone.now())
    elif config.revocation_scope == "in_use":
        certificates = certificates.filter(lifecycle="in_use")
    return certificates


@system_job(interval=60)
class CertificateRevocationJob(JobRunner):
    class Meta:
        name = "Certificate Revocation Monitoring"

    def run(self, *args, **kwargs):
        return run_revocations(self, timezone.now())


class RevocationContinuationJob(JobRunner):
    class Meta:
        name = "Certificate Revocation Continuation"

    def run(self, *, as_of, cursor, **kwargs):
        return run_revocations(self, datetime.fromisoformat(as_of), cursor)


@monitoring_snapshot
def run_revocations(runner, as_of, cursor=None):
    """Continue oldest-first work in the queue before exhausting the RQ timeout."""
    import uuid
    from django.core.cache import cache
    from .models import Certificate
    from .services.revocation import check

    config = current_settings()
    if not config.monitoring_enabled or not config.revocation_enabled:
        return {"skipped": "revocation_disabled"}
    job = get_current_job()
    timeout = (job.timeout if job else None) or 300
    # Leave time for two methods with up to three 15-second requests each.
    deadline = monotonic() + max(1, timeout - 120)
    token = uuid.uuid4().hex
    if not cache.add("ncm:revocation-job", token, timeout=max(timeout, 300) + 60):
        return {"skipped": "already_running"}
    continuation = None
    count = failed = 0
    try:
        certificates = due_revocations(Certificate.objects.select_related("parent_certificate"), config, as_of=as_of)
        if cursor:
            timestamp, pk = cursor
            if timestamp is None:
                certificates = certificates.filter(Q(revocation_checked_at__isnull=False) | Q(pk__gt=pk))
            else:
                last = datetime.fromisoformat(timestamp)
                certificates = certificates.filter(
                    Q(revocation_checked_at__gt=last) | Q(revocation_checked_at=last, pk__gt=pk)
                )
        ordered = certificates.order_by(F("revocation_checked_at").asc(nulls_first=True), "pk")
        for certificate in ordered.iterator(chunk_size=100):
            if count + failed and monotonic() >= deadline:
                continuation = cursor
                break
            checked = certificate.revocation_checked_at
            cursor = (checked.isoformat() if checked else None, certificate.pk)
            try:
                check(certificate)
            except Exception:
                failed += 1
                runner.logger.exception("Revocation check failed for certificate %s", certificate.pk)
            else:
                count += 1
    finally:
        if cache.get("ncm:revocation-job") == token:
            cache.delete("ncm:revocation-job")
    if continuation:
        RevocationContinuationJob.enqueue(as_of=as_of.isoformat(), cursor=continuation, job_timeout=max(timeout, 300))
    return {"checked": count, "failed": failed, "continued": bool(continuation)}
