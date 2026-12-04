"""Audit settings writes at the model boundary, across UI/API/commands."""
from django.db.models.signals import pre_save, post_save
from django.dispatch import receiver
from netbox.context import current_request
from ..operational_models import AlertSettings
from ..activity import SettingsAuditRecord


@receiver(pre_save, sender=AlertSettings)
def settings_before(sender, instance, **kwargs):
    previous=sender.objects.filter(pk=instance.pk).first() if instance.pk else None
    ignored={"id","last_health_scan","last_alert_evaluation"}
    instance._audit_changed=[f.name for f in sender._meta.fields if f.name not in ignored
                             and (previous is None or getattr(previous,f.attname) != getattr(instance,f.attname))]


@receiver(post_save, sender=AlertSettings)
def settings_after(sender, instance, raw=False, **kwargs):
    if raw or not getattr(instance,"_audit_changed",None):
        return
    request=current_request.get()
    user=getattr(request,"user",None)
    SettingsAuditRecord.objects.create(actor=user.get_username() if getattr(user,"is_authenticated",False) else "system",
                                       changed_fields=instance._audit_changed)
    from .events import emit
    emit("settings_changed",instance,user=user if getattr(user,"is_authenticated",False) else None)
