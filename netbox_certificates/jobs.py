from datetime import timedelta

from django.core.management import call_command
from django.utils import timezone
from django.db.models import F, Q
from netbox.jobs import JobRunner, system_job

from .operational_models import AlertSettings
from .services.alerts import dispatch_alerts
from .services.health import refresh_health_findings
from .services.monitoring_settings import monitoring_snapshot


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
        result = {"health": None, "alerts": None}
        # Refresh inexpensive stored validity state on every worker cycle.
        call_command("refresh_certificate_status", verbosity=0)
        if config.health_scan_enabled and processing_due(config.last_health_scan, config.health_scan_interval_minutes, now):
            result["health"] = refresh_health_findings()
            AlertSettings.objects.filter(pk=1).update(last_health_scan=timezone.now())
            self.logger.info("Health scan: %s active findings", result["health"]["active"])
        if processing_due(config.last_alert_evaluation, config.alert_interval_minutes, now):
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


def due_revocations(queryset, config):
    cutoff = timezone.now() - timedelta(hours=max(1,config.revocation_interval_hours))
    certificates = queryset.filter(Q(revocation_checked_at__isnull=True)|Q(revocation_checked_at__lte=cutoff))
    eligible = Q(pk__in=[])
    for method in ((config.revocation_strategy,) if config.revocation_strategy in {"crl", "ocsp"} else ("crl", "ocsp")):
        local = "monitoring_overrides__" + method
        method_enabled = Q(**{local: "enabled"})
        if config.monitoring_defaults.get(method, False):
            method_enabled |= Q(**{local: "inherit"}) | ~Q(monitoring_overrides__has_key=method)
        eligible |= method_enabled
    certificates = certificates.filter(eligible)
    if config.revocation_scope == "valid":
        certificates = certificates.filter(valid_from__lte=timezone.now(),valid_to__gte=timezone.now())
    elif config.revocation_scope == "in_use":
        certificates = certificates.filter(lifecycle="in_use")
    return certificates


@system_job(interval=60)
class CertificateRevocationJob(JobRunner):
    class Meta:
        name = "Certificate Revocation Monitoring"

    @monitoring_snapshot
    def run(self, *args, **kwargs):
        from netbox_certificates.services.monitoring_settings import switches as monitoring_switches
        switches = monitoring_switches()
        if not switches.get("enabled", True) or not switches.get("revocation_enabled", False):
            return {"skipped": "revocation_disabled"}
        from django.core.cache import cache
        from .models import Certificate
        from .services.revocation import check
        import uuid
        token = uuid.uuid4().hex
        if not cache.add("ncm:revocation-job",token,timeout=3600):
            return {"skipped":"already_running"}
        try:
            config = AlertSettings.objects.filter(pk=1).first() or AlertSettings()
            certificates = due_revocations(Certificate.objects.select_related("parent_certificate"), config)
            count = failed = 0
            for certificate in certificates.order_by(F("revocation_checked_at").asc(nulls_first=True), "pk").iterator(chunk_size=100):
                try:
                    check(certificate)
                except Exception:
                    failed += 1
                    self.logger.exception("Revocation check failed for certificate %s", certificate.pk)
                    continue
                count += 1
            return {"checked": count, "failed": failed}
        finally:
            if cache.get("ncm:revocation-job") == token:
                cache.delete("ncm:revocation-job")
