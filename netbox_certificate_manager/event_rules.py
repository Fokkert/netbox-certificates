"""Optional channel action on hosts exposing the native plugin-action registry.

Earlier supported hosts can consume the same events with built-in webhook,
notification and script actions.
"""
try:
    from netbox.event_rules import EventRuleAction
except ImportError:
    EventRuleAction = None

event_rule_actions = []


def send_operational_notification(channel_id, event):
    from netbox.plugins import get_plugin_config
    from django.utils import timezone
    from .operational_models import AlertChannel, AlertSettings, AlertEvent
    from .services.alerts import _send_email, _send_webhook
    channel=AlertChannel.objects.filter(pk=channel_id,enabled=True).first()
    config=get_plugin_config("netbox_certificate_manager","monitoring") or {}
    prefs=AlertSettings.objects.filter(pk=1).first() or AlertSettings()
    if channel is None or not config.get("notifications_enabled",True) or not prefs.notifications_enabled:
        return {"result":"disabled"}
    payload={"finding":{"summary":event["event_type"].replace("_"," ").title(),
                        "severity":"info","status":event["outcome"]},
             "object":{"display":event["display"]},"notification_fields":[]}
    record=AlertEvent(channel=channel,status="failed",attempt_count=1,last_attempted_at=timezone.now(),
                      payload_summary={"event_type":event["event_type"],"object_type":event["object_type"],"object_id":event["object_id"]})
    try:
        if channel.channel_type == "email":
            _send_email(channel,channel.subject_prefix+" "+payload["finding"]["summary"],payload)
        elif channel.channel_type == "webhook":
            _send_webhook(channel,payload)
        elif channel.channel_type == "mattermost":
            from .services.mattermost import send
            send(channel,payload)
        else:
            raise ValueError("Unsupported channel")
        record.status="delivered"
        record.delivered_at=timezone.now()
    except Exception as exc:
        record.error=type(exc).__name__+": operational notification delivery failed."
    # Do not emit delivery events here: rules targeting delivery outcomes could recurse.
    record.save()
    return {"result":record.status}


if EventRuleAction is not None:
    from .operational_models import AlertChannel

    class CertificateChannelAction(EventRuleAction):
        slug="netbox_certificate_manager.notify"
        label="Certificate notification channel"
        description="Send a concise operational notification through a configured channel"
        object_model=AlertChannel
        object_required=True

        def enqueue(self, *, event_rule, event_context, action_object, action_data):
            from django_rq import get_queue
            from netbox.config import get_config
            from netbox.constants import RQ_QUEUE_DEFAULT
            # Allowlist scalars; never persist request data, snapshots or arbitrary action_data.
            event={"event_type":str(event_context["event_type"])[:100],
                   "object_type":str(event_context["object_type"])[:100],
                   "object_id":event_context.get("object_id"),
                   "display":str(action_data.get("display","Object"))[:200],
                   "outcome":str(action_data.get("outcome","changed"))[:32]}
            queue=get_queue(get_config().QUEUE_MAPPINGS.get("webhook",RQ_QUEUE_DEFAULT))
            queue.enqueue("netbox_certificate_manager.event_rules.send_operational_notification",action_object.pk,event)

    event_rule_actions=[CertificateChannelAction]
