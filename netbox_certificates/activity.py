"""Read-only operational history. Records never contain cryptographic material."""
from django.db import models
from django.utils import timezone


class ServiceCheckRecord(models.Model):
    _netbox_private = True
    created = models.DateTimeField(default=timezone.now, db_index=True)
    service_id = models.PositiveBigIntegerField(db_index=True)
    service_name = models.CharField(max_length=160)
    url = models.CharField(max_length=2048, blank=True)
    result = models.CharField(max_length=16, choices=[("match", "Match"), ("mismatch", "Mismatch"), ("failed", "Connection failed"), ("unconfigured", "No expected certificate")])
    duration_ms = models.PositiveIntegerField(default=0)
    fingerprint = models.CharField(max_length=64, blank=True)

    class Meta:
        app_label = "netbox_certificates"
        ordering = ("-created", "-pk")
        default_permissions = ()


class PrivateKeyAccessRecord(models.Model):
    _netbox_private = True
    created = models.DateTimeField(default=timezone.now, db_index=True)
    key_id = models.PositiveBigIntegerField()
    key_name = models.CharField(max_length=160)
    actor = models.CharField(max_length=150)
    operation = models.CharField(max_length=32)
    result = models.CharField(max_length=16, choices=[("success", "Decrypted"), ("failed", "Decryption failed"), ("denied", "Access denied")])
    response_status = models.PositiveSmallIntegerField(default=200)

    class Meta:
        app_label = "netbox_certificates"
        ordering = ("-created", "-pk")
        default_permissions = ()


class RevocationCheckRecord(models.Model):
    _netbox_private = True
    created = models.DateTimeField(default=timezone.now, db_index=True)
    certificate_id = models.PositiveBigIntegerField(db_index=True)
    certificate_name = models.CharField(max_length=200)
    method = models.CharField(max_length=8)
    result = models.CharField(max_length=16)
    reason = models.CharField(max_length=80, blank=True)
    evidence = models.JSONField(default=dict, blank=True)
    actor = models.CharField(max_length=150, default="system")
    class Meta:
        ordering = ("-created", "-pk")
        default_permissions = ()


class SettingsAuditRecord(models.Model):
    _netbox_private = True
    created = models.DateTimeField(default=timezone.now, db_index=True)
    actor = models.CharField(max_length=150, default="system")
    changed_fields = models.JSONField(default=list)
    result = models.CharField(max_length=16, default="success")

    class Meta:
        ordering = ("-created", "-pk")
        default_permissions = ()
