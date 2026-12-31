from .monitoring_settings import current_settings, monitoring_snapshot, switches as monitoring_switches
from .network import request as network_request
import json
from datetime import timedelta

from django.core.mail import EmailMultiAlternatives
from ..constants import WEBHOOK_METHODS
from .email_templates import render_notification
from django.utils import timezone
from netbox_certificates.version import __version__

from ..operational_choices import (
    AlertChannelTypeChoices,
    AlertEventStatusChoices,
    FindingStatusChoices,
)
from ..operational_models import AlertEvent, AlertRule, HealthFinding
from ..finding_catalog import LIVE_CODES, monitored_findings
from .expiry import certificate_alert_due
from .delivery_errors import DeliveryConfigurationError, smtp_context


def _matches(rule, finding):
    from .health import check_name, expiration_monitored, live_target_exists
    from .monitoring_settings import enabled
    obj = finding.affected_object
    check = finding.evidence.get("method", "crl") if finding.category == "revocation" else check_name(finding.code, finding.category, obj)
    if obj is None or not enabled(obj, check) or not enabled(obj, check, notifications=True):
        return False
    if finding.category == "revocation" and finding.code != "CERT_REVOCATION_REVOKED":
        if obj.revocation_status == "revoked":
            return False
        if obj.revocation_status == "good" and finding.status != FindingStatusChoices.RESOLVED:
            return False
    if finding.code in LIVE_CODES and (
        not getattr(obj, "certificate_check_enabled", False) or not live_target_exists(obj, finding.evidence.get("url"))
    ):
        return False
    if finding.code not in rule.finding_codes:
        return False
    if rule.severities and finding.severity not in rule.severities:
        return False

    if finding.status == FindingStatusChoices.RESOLVED:
        if finding.details.get("resolution") == "superseded":
            return False
        if finding.code == "CERT_EXPIRING" and obj.valid_to and obj.valid_to <= timezone.now():
            return False
        if not rule.notify_on_recovery:
            return False
    elif rule.statuses and finding.status not in rule.statuses:
        return False

    if finding.code in {"CERT_EXPIRING", "CERT_EXPIRED", "CERT_NOT_YET_VALID"}:
        if not expiration_monitored(obj):
            return False
        if finding.status != FindingStatusChoices.RESOLVED:
            now = timezone.now()
            if finding.code == "CERT_NOT_YET_VALID":
                return bool(obj.valid_from and now < obj.valid_from)
            if not obj.valid_to or (obj.valid_from and now < obj.valid_from):
                return False
            if (now >= obj.valid_to) != (finding.code == "CERT_EXPIRED"):
                return False
            return certificate_alert_due(obj, now=now)

    return True


def _recent_event(rule, channel, finding):
    delivered = AlertEvent.objects.filter(
        rule=rule,
        channel=channel,
        finding=finding,
        status=AlertEventStatusChoices.DELIVERED,
    )

    # Each occurrence has its own delivery history.
    delivered = delivered.filter(created__gte=finding.first_detected)
    if finding.status == FindingStatusChoices.RESOLVED:
        # Only send a recovery to a destination that received this occurrence.
        last = delivered.order_by("-created", "-pk").values_list("payload_summary", flat=True).first()
        return not last or last.get("finding_status") == FindingStatusChoices.RESOLVED

    delivered = delivered.exclude(payload_summary__finding_status=FindingStatusChoices.RESOLVED)

    last = delivered.order_by("-created").first()
    if last is None:
        return False
    if rule.repeat_minutes == 0:
        return True

    interval_minutes = max(rule.cooldown_minutes or 0, rule.repeat_minutes or 0)
    if interval_minutes <= 0:
        return False
    cutoff = timezone.now() - timedelta(minutes=interval_minutes)
    return bool(last.created and last.created >= cutoff)


def _payload(rule, finding):
    obj = finding.affected_object
    from .notification_context import object_url, fields
    return {
        "plugin_version": __version__,
        "rule": rule.name,
        "finding": {
            "id": finding.pk,
            "code": finding.code,
            "category": finding.category,
            "severity": finding.severity,
            "status": finding.status,
            "summary": finding.summary,
            "details": finding.details,
            "evidence": finding.evidence,
        },
        "object": {
            "type": finding.object_type.model,
            "id": finding.object_id,
            "display": str(obj) if obj is not None else None,
            "url": object_url(obj) if obj is not None else "",
        },
        "notification_fields": fields(obj,finding),
    }




def _email_connection(channel):
    from .encryption import decrypt_text
    password = decrypt_text(channel.smtp_password_encrypted, default="")
    from .smtp import ConfigurableTLSBackend
    if not channel.smtp_host:
        raise DeliveryConfigurationError("Set the SMTP hostname before sending a test.")
    if not channel.from_email:
        raise DeliveryConfigurationError("Set the SMTP sender address before sending a test.")
    if not channel.recipients:
        raise DeliveryConfigurationError("Add at least one recipient before sending a test.")
    if bool(channel.smtp_username) != bool(password):
        raise DeliveryConfigurationError("Set both SMTP username and password, or clear both for an anonymous relay.")
    # Django 6.1 uses MAILERS in NetBox 4.7. An explicit alias prevents fallback
    # to EMAIL_* settings, including EMAIL_SSL_KEYFILE, during construction.
    return ConfigurableTLSBackend(
        alias="netbox_certificates",
        verify_tls=channel.smtp_verify_tls,
        host=channel.smtp_host,
        port=channel.smtp_port,
        username=channel.smtp_username or "",
        password=password or "",
        use_tls=channel.smtp_use_tls,
        use_ssl=channel.smtp_use_ssl,
        fail_silently=False,
        timeout=15,
    )


def _send_email(channel, subject, payload):
    body, html = render_notification(subject, payload)
    connection = _email_connection(channel)
    message = EmailMultiAlternatives(
        subject=subject,
        body=body,
        from_email=channel.from_email,
        to=list(channel.recipients),
    )
    message.attach_alternative(html, "text/html")
    try:
        sent = connection.send_messages([message])
    except Exception as exc:
        # Keep the stage and sanitized transport context for test and scheduled deliveries.
        exc.smtp_context = smtp_context(channel)
        try:
            connection.close()
        except OSError:
            pass  # Preserve the original failure if the server has already disconnected.
        raise
    if not sent:
        raise DeliveryConfigurationError("SMTP accepted no messages. Check the recipient list.")
    return sent


def _send_webhook(channel, payload):
    from .encryption import decrypt_json, decrypt_text
    method = channel.webhook_method
    if method not in WEBHOOK_METHODS:
        raise ValueError("Unsupported webhook HTTP method.")
    headers = {"User-Agent": f"netbox-certificates/{__version__}",
               **decrypt_json(channel.webhook_headers_encrypted)}
    data = {"params": {"payload": json.dumps(payload, default=str)}} if method in {"GET", "HEAD", "OPTIONS"} else {"json": payload}
    network_request(method, decrypt_text(channel.webhook_url_encrypted), headers=headers,
        timeout=15, verify=channel.webhook_verify_tls,
        json_body=data.get("json"), params=data.get("params"))



def _send_test_channel(channel):
    """Send a neutral test message without requiring or modifying a HealthFinding."""
    if not monitoring_switches().get("notifications_enabled", True):
        raise DeliveryConfigurationError("Notifications are disabled in SSL Certificates settings.")
    payload = {
        "type": "netbox-certificates-alert-test",
        "plugin_version": __version__,
        "channel": channel.name,
        "timestamp": timezone.now().isoformat(),
    }
    if channel.channel_type == AlertChannelTypeChoices.EMAIL:
        _send_email(
            channel,
            f"{channel.subject_prefix} Test notification",
            payload,
        )
    elif channel.channel_type == AlertChannelTypeChoices.WEBHOOK:
        _send_webhook(channel, payload)
    elif channel.channel_type == "mattermost":
        from .mattermost import send
        send(channel, payload)
    else:
        raise ValueError(f"Unsupported alert channel type: {channel.channel_type}")
    return payload


def send_test_channel(channel):
    """Record both successful and failed test deliveries in the shared log."""
    from .delivery_errors import diagnostic
    event = AlertEvent(channel=channel, status=AlertEventStatusChoices.FAILED,
                       attempt_count=1, last_attempted_at=timezone.now(),
                       payload_summary={"test": True, "channel_type": channel.channel_type})
    try:
        payload = _send_test_channel(channel)
    except Exception as exc:
        event.error = diagnostic(exc)
        event.save()
        raise
    event.status = AlertEventStatusChoices.DELIVERED
    event.delivered_at = timezone.now()
    event.save()
    return payload


def _deliver(channel, rule, finding):
    payload = _payload(rule, finding)
    if channel.channel_type == AlertChannelTypeChoices.EMAIL:
        subject = f"{channel.subject_prefix} {finding.severity.upper()}: {finding.summary}"
        _send_email(channel, subject, payload)
    elif channel.channel_type == AlertChannelTypeChoices.WEBHOOK:
        _send_webhook(channel, payload)
    elif channel.channel_type == "mattermost":
        from .mattermost import send
        send(channel, payload)
    else:
        raise ValueError(f"Unsupported alert channel type: {channel.channel_type}")
    return payload


@monitoring_snapshot
def dispatch_alerts(rule_ids=None, bypass_cooldown=False, *, user=None):
    from .delivery import delivery_claim, deliver_with_retries
    from .events import emit
    delivered = failed = skipped = 0
    settings = current_settings()
    if not settings.notifications_enabled:
        return {"delivered": 0, "failed": 0, "skipped": 0}
    if user is None and settings.monitoring_enabled and settings.health_scan_enabled:
        from .health import promote_expired_warnings
        promote_expired_warnings(timezone.now())
    findings = monitored_findings(HealthFinding.objects.all(), settings).filter(
        status__in=(
            FindingStatusChoices.ACTIVE,
            FindingStatusChoices.ACKNOWLEDGED,
            FindingStatusChoices.RESOLVED,
        )
    ).select_related("object_type", "related_type")
    if not settings.service_checks_enabled:
        findings = findings.exclude(code__in=LIVE_CODES)
    rules = AlertRule.objects.filter(enabled=True)
    if rule_ids is not None:
        rules = rules.filter(pk__in=list(rule_ids))
    if user is not None:
        # Manual delivery must respect the initiating user's object constraints.
        from ..permissions import action_queryset
        rules = rules.filter(pk__in=action_queryset(AlertRule, user, "test").values("pk"))
        findings = findings.restrict(user, "view")
    # Retry on every eligible evaluation, even after a long outage. Only
    # successful deliveries consume a repeat interval. Recheck under the claim.
    from django.db.models import Max, Q
    from itertools import islice
    for rule in rules:
        channels = rule.channels.filter(enabled=True)
        if user is not None:
            channels = channels.restrict(user, "view")
        channels = list(channels)
        if not channels:
            continue
        eligible = findings.filter(code__in=rule.finding_codes)
        if not rule.notify_on_recovery:
            eligible = eligible.exclude(status="resolved")
        else:
            sent = AlertEvent.objects.filter(rule=rule, channel__in=channels, status="delivered")
            eligible = eligible.filter(~Q(status="resolved") | Q(pk__in=sent.values("finding_id")))
        stream = eligible.prefetch_related("affected_object").iterator(chunk_size=200)
        while batch := list(islice(stream, 200)):
            # Skip known successes before opening a transaction per delivery.
            recent = {}
            if not bypass_cooldown:
                successes = AlertEvent.objects.filter(rule=rule, channel__in=channels,
                    finding__in=batch, status="delivered").exclude(payload_summary__finding_status="resolved")
                recent = {(row["finding_id"], row["channel_id"]): row["latest"]
                          for row in successes.values("finding_id", "channel_id").annotate(latest=Max("created"))}
            for finding in batch:
                if not _matches(rule, finding):
                    continue
                for channel in channels:
                    last = recent.get((finding.pk, channel.pk))
                    interval = max(rule.repeat_minutes or 0, rule.cooldown_minutes or 0)
                    if (finding.status != "resolved" and last and last >= finding.first_detected
                            and (rule.repeat_minutes == 0 or last >= timezone.now() - timedelta(minutes=interval))):
                        skipped += 1
                        continue
                    with delivery_claim(rule, channel, finding) as acquired:
                        recovery = finding.status == FindingStatusChoices.RESOLVED
                        if not acquired:
                            skipped += 1
                            continue
                        if (recovery or not bypass_cooldown) and _recent_event(rule, channel, finding):
                            skipped += 1
                            continue
                        # Another worker may have completed a scan while this
                        # batch was being delivered. Recheck only actual sends.
                        current = findings.filter(pk=finding.pk, status=finding.status,
                                                  first_detected=finding.first_detected).first()
                        if current is None or not _matches(rule, current):
                            skipped += 1
                            continue
                        finding = current
                        event = AlertEvent(rule=rule, channel=channel, finding=finding,
                                           status=AlertEventStatusChoices.FAILED)
                        attempts, error = deliver_with_retries(_deliver, channel, rule, finding)
                        event.attempt_count = attempts
                        event.last_attempted_at = timezone.now()
                        event.payload_summary = {
                            "finding_code": finding.code,
                            "finding_status": finding.status,
                            "severity": finding.severity,
                            "object_type": finding.object_type.model,
                            "object_id": finding.object_id,
                        }
                        if error is None:
                            event.status = AlertEventStatusChoices.DELIVERED
                            event.delivered_at = timezone.now()
                            delivered += 1
                        else:
                            event.error = error
                            failed += 1
                        event.save()
                        emit("alert_failed" if error else "alert_delivered", event,
                             outcome="failed" if error else "success")
    return {"delivered": delivered, "failed": failed, "skipped": skipped}
