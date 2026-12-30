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
    from .health import check_name
    from .monitoring_settings import enabled
    obj = finding.affected_object
    check = finding.evidence.get("method", "crl") if finding.category == "revocation" else check_name(finding.code, finding.category, obj)
    if obj is None or not enabled(obj, check) or not enabled(obj, check, notifications=True):
        return False
    if finding.code in LIVE_CODES and not getattr(obj, "certificate_check_enabled", False):
        return False
    if rule.finding_codes and finding.code not in rule.finding_codes:
        return False
    if rule.categories and finding.category not in rule.categories:
        return False
    if rule.severities and finding.severity not in rule.severities:
        return False

    if finding.status == FindingStatusChoices.RESOLVED:
        if not rule.notify_on_recovery:
            return False
    elif rule.statuses and finding.status not in rule.statuses:
        return False

    if rule.object_types and obj._meta.label_lower not in set(rule.object_types):
        return False

    if rule.owner_ids:
        owner_id = getattr(obj, "owner_id", None)
        if owner_id not in {int(value) for value in rule.owner_ids if str(value).isdigit()}:
            return False

    if rule.tag_names:
        tags = getattr(obj, "tags", None)
        if tags is None:
            return False
        object_tag_names = set(tags.values_list("name", flat=True))
        if not object_tag_names.intersection({str(value) for value in rule.tag_names}):
            return False

    if finding.code in {"CERT_EXPIRING", "CERT_EXPIRED"} and finding.status != FindingStatusChoices.RESOLVED:
        if not certificate_alert_due(obj):
            return False

    if rule.services.exists():
        service_ids = set(rule.services.values_list("pk", flat=True))
        if obj._meta.label_lower == "netbox_certificates.service":
            if obj.pk not in service_ids:
                return False
        elif hasattr(obj, "services"):
            if not obj.services.filter(pk__in=service_ids).exists():
                return False
        else:
            # A finding whose primary object is not directly service-linked can
            # still be related to a Service.
            related = finding.related_object
            if not (
                related is not None
                and related._meta.label_lower == "netbox_certificates.service"
                and related.pk in service_ids
            ):
                return False

    if rule.groups.exists():
        group_ids = set(rule.groups.values_list("pk", flat=True))
        groups = getattr(obj, "groups", None)
        if groups is None or not groups.filter(pk__in=group_ids).exists():
            return False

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
        return not delivered.exists() or delivered.filter(
            payload_summary__finding_status=FindingStatusChoices.RESOLVED
        ).exists()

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


def _failed_event_blocked(rule, channel, finding):
    """Stop repeated failing deliveries until configuration or finding state changes."""
    since = max(value for value in (finding.first_detected, rule.last_updated, channel.last_updated) if value)
    failures = AlertEvent.objects.filter(rule=rule, channel=channel, finding=finding,
        status=AlertEventStatusChoices.FAILED, created__gte=since,
        payload_summary__finding_status=finding.status)
    last = failures.order_by("-created").first()
    if last is None:
        return False
    # A configuration/TLS/policy failure must be corrected before an automatic retry.
    if last.error.split(":", 1)[0] in {"ValueError", "ValidationError", "DestinationDenied", "SSLError", "SSLCertVerificationError", "SMTPAuthenticationError", "DeliveryConfigurationError", "PrivateKeyEncryptionError"}:
        return True
    if failures.count() >= 3:
        return True
    return last.created >= timezone.now() - timedelta(minutes=max(15, rule.cooldown_minutes))


@monitoring_snapshot
def dispatch_alerts(rule_ids=None, bypass_cooldown=False, *, user=None):
    from .delivery import delivery_claim, deliver_with_retries
    from .events import emit
    delivered = failed = skipped = 0
    settings = current_settings()
    if not settings.notifications_enabled:
        return {"delivered": 0, "failed": 0, "skipped": 0}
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
    for rule in rules.prefetch_related("services", "groups"):
        channels = rule.channels.filter(enabled=True)
        if user is not None:
            channels = channels.restrict(user, "view")
        channels = list(channels)
        if not channels:
            continue
        for finding in findings:
            if not _matches(rule, finding):
                continue
            for channel in channels:
                with delivery_claim(rule, channel, finding) as acquired:
                    recovery = finding.status == FindingStatusChoices.RESOLVED
                    if not acquired or (not bypass_cooldown and _failed_event_blocked(rule, channel, finding)):
                        skipped += 1
                        continue
                    if (recovery or not bypass_cooldown) and _recent_event(rule, channel, finding):
                        skipped += 1
                        continue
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
