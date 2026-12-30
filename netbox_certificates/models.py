from django.contrib.contenttypes.fields import GenericForeignKey
from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import ValidationError
from django.db import models
from .model_mixins import MonitoringModel, RequestedModel, SecretSafeModel
from django.db.models.signals import post_delete
from django.dispatch import receiver
from django.urls import reverse
from django.utils.translation import gettext_lazy as _
from netbox.models import NetBoxModel
from .model_mixins import PrimaryModel, isolated_tags

from .querysets import PluginQuerySet
from .group_types import GROUP_TYPES, validate_group

from .choices import (
    AlertMethodChoices,
    AlertRepeatModeChoices,
    AlertTriggerUnitChoices,
    BundleFormatChoices,
    BundleStatusChoices,
    CertificateStatusChoices,
    LinkOriginChoices,
    LinkRelationChoices,
    SourceFormatChoices,
)


class ArtifactGroup(PrimaryModel):
    """Hierarchical user-managed group for certificate objects and Bundles."""

    name = models.CharField(max_length=200, unique=True)
    group_type = models.CharField(max_length=16, choices=GROUP_TYPES, default="group")
    parent = models.ForeignKey(
        "self",
        on_delete=models.SET_NULL,
        blank=True,
        null=True,
        related_name="children",
        verbose_name="parent group",
    )

    class Meta:
        ordering = ("name",)
        verbose_name = "group"
        verbose_name_plural = "groups"
        permissions = (("archive_export", "Can archive-export groups"),)

    def __str__(self):
        return self.name

    def get_absolute_url(self):
        return reverse("plugins:netbox_certificates:artifactgroup", args=[self.pk])

    def ancestor_ids(self):
        """Return ancestor primary keys, protecting against cycles."""
        result = []
        current = self.parent
        visited = set()
        while current is not None and current.pk not in visited:
            visited.add(current.pk)
            result.append(current.pk)
            current = current.parent
        return result

    def descendant_ids(self):
        """Return descendant primary keys for hierarchy validation and UI filtering."""
        if not self.pk:
            return []
        from collections import defaultdict
        children = defaultdict(list)
        for pk, parent_id in ArtifactGroup.objects.values_list("pk", "parent_id"):
            children[parent_id].append(pk)
        found = set()
        pending = list(children[self.pk])
        while pending:
            pk = pending.pop()
            if pk not in found:
                found.add(pk)
                pending.extend(children[pk])
        found.discard(self.pk)
        return sorted(found)

    def clean(self):
        super().clean()
        validate_group(self)
        if self.parent_id is None:
            return
        if self.pk and self.parent_id == self.pk:
            raise ValidationError({"parent": "A group cannot be its own parent."})
        if self.pk and self.parent_id in set(self.descendant_ids()):
            raise ValidationError({"parent": "A group cannot be nested below one of its descendants."})


class CertificateAuthority(PrimaryModel):
    """Manually managed logical authority, separate from verified issuer certificates."""

    name = models.CharField(max_length=255, db_index=True)
    issuer_dn = models.TextField(blank=True)
    authority_type = models.CharField(max_length=16, default="internal", choices=[("public", "Public"), ("enterprise", "Enterprise"), ("internal", "Internal"), ("other", "Other")])
    status = models.CharField(max_length=16, default="active", choices=[("active", "Active"), ("inactive", "Inactive"), ("retired", "Retired")])
    organization = models.CharField(max_length=255, blank=True)
    website = models.URLField(blank=True)
    enrollment_url = models.URLField(blank=True)
    management_url = models.URLField(blank=True)
    crl_urls = models.JSONField(default=list, blank=True)
    ocsp_urls = models.JSONField(default=list, blank=True)
    tenant = models.ForeignKey("tenancy.Tenant", on_delete=models.SET_NULL, null=True, blank=True, related_name="ncm_authorities")

    class Meta:
        ordering = ("name", "pk")
        verbose_name = "certificate authority"
        verbose_name_plural = "certificate authorities"

    def __str__(self):
        return self.name

    def get_absolute_url(self):
        return reverse("plugins:netbox_certificates:certificateauthority", args=[self.pk])


class Certificate(SecretSafeModel, RequestedModel, MonitoringModel, PrimaryModel):
    @property
    def validity(self):
        from .services.status import certificate_validity
        return certificate_validity(self)

    lifecycle = models.CharField(max_length=24, default="unclassified", choices=[(v, v.replace("_", " ").title()) for v in ("unclassified", "issued", "in_use", "pending_retirement", "superseded", "retired", "revoked")])
    authority_assignment = models.CharField(max_length=16, default="manual", editable=False)
    parsed_metadata = models.JSONField(default=dict, blank=True, editable=False)
    revocation_status = models.CharField(max_length=16, default="not_checked", editable=False)
    revocation_evidence = models.JSONField(default=dict, blank=True, editable=False)
    revocation_checked_at = models.DateTimeField(null=True, blank=True, editable=False, db_index=True)
    revocation_verified_at = models.DateTimeField(null=True, blank=True, editable=False)
    name = models.CharField(max_length=200)
    status = models.CharField(max_length=32, choices=CertificateStatusChoices, default=CertificateStatusChoices.INVALID, editable=False)
    source_filename = models.CharField(max_length=255, blank=True)
    source_format = models.CharField(max_length=32, choices=SourceFormatChoices, default=SourceFormatChoices.PEM, editable=False)
    material = models.TextField(verbose_name=_("certificate material"))
    fingerprint_sha256 = models.CharField(max_length=64, unique=True, editable=False)
    public_key_fingerprint = models.CharField(max_length=64, db_index=True, editable=False)
    serial_number = models.CharField(max_length=128, blank=True, editable=False)
    subject = models.TextField(blank=True, editable=False)
    issuer = models.TextField(blank=True, editable=False)
    authority = models.ForeignKey(
        CertificateAuthority,
        on_delete=models.SET_NULL,
        blank=True,
        null=True,
        related_name="certificates",
    )
    subject_alternative_names = models.JSONField(default=list, blank=True, editable=False)
    valid_from = models.DateTimeField(blank=True, null=True, editable=False)
    valid_to = models.DateTimeField(blank=True, null=True, editable=False, db_index=True)
    signature_algorithm = models.CharField(max_length=128, blank=True, editable=False)
    key_type = models.CharField(max_length=32, blank=True, editable=False)
    key_size = models.PositiveIntegerField(blank=True, null=True, editable=False)
    curve = models.CharField(max_length=64, blank=True, editable=False)
    is_ca = models.BooleanField(default=False, editable=False)
    parent_certificate = models.ForeignKey(
        "self", on_delete=models.SET_NULL, blank=True, null=True, related_name="issued_certificates", editable=False
    )
    supersedes = models.ForeignKey(
        "self", on_delete=models.SET_NULL, blank=True, null=True, related_name="superseded_by", editable=False
    )
    trigger_unit = models.CharField(
        max_length=16, choices=AlertTriggerUnitChoices, blank=True, default="day", verbose_name="Trigger Unit"
    )
    alert_trigger = models.PositiveIntegerField(blank=True, null=True, default=30, verbose_name="Alert Trigger")
    groups = models.ManyToManyField(ArtifactGroup, blank=True, related_name="certificates")

    class Meta:
        ordering = ("name", "valid_to")
        verbose_name = "certificate"
        verbose_name_plural = "certificates"
        permissions = (
            ("view_plugin", "Can access SSL Certificates and its overview"),
            ("download", "Can download material"),
            ("check_revocation", "Can check certificate revocation"),
        )

    def __str__(self):
        return self.name

    def get_absolute_url(self):
        return reverse("plugins:netbox_certificates:certificate", args=[self.pk])

    def clean(self):
        super().clean()
        has_unit = bool(self.trigger_unit)
        has_trigger = self.alert_trigger is not None
        if has_unit != has_trigger:
            raise ValidationError("Alert Trigger and Trigger Unit must be configured together.")
        if self.alert_trigger is not None and self.alert_trigger <= 0:
            raise ValidationError({"alert_trigger": "Alert Trigger must be greater than zero."})


class PrivateKey(SecretSafeModel, RequestedModel, MonitoringModel, PrimaryModel):
    curve = models.CharField(max_length=64, blank=True, editable=False)
    public_key_pem = models.TextField(blank=True, editable=False)
    status = models.CharField(max_length=16, default="active", choices=[("active", "Active"), ("retired", "Retired"), ("compromised", "Compromised")])
    name = models.CharField(max_length=200)
    source_filename = models.CharField(max_length=255, blank=True)
    source_format = models.CharField(max_length=32, choices=SourceFormatChoices, default=SourceFormatChoices.PEM, editable=False)
    encrypted_material = models.BinaryField(editable=False)
    material_sha256 = models.CharField(max_length=64, editable=False)
    public_key_fingerprint = models.CharField(max_length=64, unique=True, editable=False)
    key_type = models.CharField(max_length=32, blank=True, editable=False)
    key_size = models.PositiveIntegerField(blank=True, null=True, editable=False)
    encrypted_on_import = models.BooleanField(default=False, editable=False)
    groups = models.ManyToManyField(ArtifactGroup, blank=True, related_name="private_keys")

    class Meta:
        ordering = ("name",)
        verbose_name = "private key"
        verbose_name_plural = "private keys"
        permissions = (("download", "Can download material"), ("use", "Can use private key to sign CSRs"))

    def __str__(self):
        return self.name

    def get_absolute_url(self):
        return reverse("plugins:netbox_certificates:privatekey", args=[self.pk])


class CSR(SecretSafeModel, RequestedModel, MonitoringModel, PrimaryModel):
    parsed_metadata = models.JSONField(default=dict, blank=True, editable=False)
    preferred_authority = models.ForeignKey(CertificateAuthority, on_delete=models.SET_NULL, null=True, blank=True, related_name="csrs")
    template = models.ForeignKey("netbox_certificates.CertificateTemplate", on_delete=models.SET_NULL, null=True, blank=True, related_name="csrs")
    name = models.CharField(max_length=200)
    source_filename = models.CharField(max_length=255, blank=True)
    source_format = models.CharField(max_length=32, choices=SourceFormatChoices, default=SourceFormatChoices.PEM, editable=False)
    material = models.TextField(verbose_name=_("CSR material"))
    fingerprint_sha256 = models.CharField(max_length=64, unique=True, editable=False)
    public_key_fingerprint = models.CharField(max_length=64, db_index=True, editable=False)
    subject = models.TextField(blank=True, editable=False)
    subject_alternative_names = models.JSONField(default=list, blank=True, editable=False)
    signature_algorithm = models.CharField(max_length=128, blank=True, editable=False)
    key_type = models.CharField(max_length=32, blank=True, editable=False)
    key_size = models.PositiveIntegerField(blank=True, null=True, editable=False)
    curve = models.CharField(max_length=64, blank=True, editable=False)
    groups = models.ManyToManyField(ArtifactGroup, blank=True, related_name="csrs")

    class Meta:
        ordering = ("name",)
        verbose_name = "CSR"
        verbose_name_plural = "CSRs"
        permissions = (("download", "Can download material"),)

    def __str__(self):
        return self.name

    def get_absolute_url(self):
        return reverse("plugins:netbox_certificates:csr", args=[self.pk])


class CertificateTemplate(PrimaryModel):
    name = models.CharField(max_length=200, unique=True)
    defaults = models.JSONField(default=dict, blank=True, help_text="Optional CSR generation defaults; explicit submitted values take precedence.")
    preferred_authority = models.ForeignKey(CertificateAuthority, on_delete=models.SET_NULL, null=True, blank=True, related_name="templates")
    class Meta:
        ordering = ("name",)
    def __str__(self):
        return self.name
    def get_absolute_url(self):
        return reverse("plugins:netbox_certificates:certificatetemplate", args=[self.pk])
    def clean(self):
        super().clean()
        from .services.csr_templates import validate_defaults
        validate_defaults(self.defaults)


class Bundle(SecretSafeModel, MonitoringModel, PrimaryModel):
    name = models.CharField(max_length=200)
    identity_fingerprint = models.CharField(
        max_length=64, blank=True, null=True, unique=True, editable=False, db_index=True
    )
    source_filename = models.CharField(max_length=255, blank=True)
    archive_format = models.CharField(max_length=32, choices=BundleFormatChoices, default=BundleFormatChoices.ZIP, editable=False)
    status = models.CharField(max_length=32, choices=BundleStatusChoices, default=BundleStatusChoices.PARTIAL, editable=False)
    encrypted_archive = models.BinaryField(blank=True, null=True, editable=False)
    import_report = models.JSONField(default=dict, blank=True, editable=False)
    certificate = models.ForeignKey(
        Certificate, on_delete=models.SET_NULL, blank=True, null=True, related_name="primary_in_bundles", editable=False
    )
    private_key = models.ForeignKey(
        PrivateKey, on_delete=models.SET_NULL, blank=True, null=True, related_name="bundles", editable=False
    )
    csr = models.ForeignKey(CSR, on_delete=models.SET_NULL, blank=True, null=True, related_name="bundles", editable=False)
    chain_certificates = models.ManyToManyField(Certificate, blank=True, related_name="chain_in_bundles", editable=False)
    groups = models.ManyToManyField(ArtifactGroup, blank=True, related_name="bundles")

    class Meta:
        ordering = ("name",)
        verbose_name = "bundle"
        verbose_name_plural = "bundles"
        permissions = (
            ("export", "Can export bundle material"),
            ("export_pfx", "Can export bundle as PKCS#12/PFX"),
        )

    def __str__(self):
        return self.name

    def get_absolute_url(self):
        return reverse("plugins:netbox_certificates:bundle", args=[self.pk])


class ArtifactLink(NetBoxModel):
    objects = PluginQuerySet.as_manager()
    tags = isolated_tags()
    source_type = models.ForeignKey(ContentType, on_delete=models.CASCADE, related_name="ncm_certificate_source_links")
    source_id = models.PositiveBigIntegerField()
    source_object = GenericForeignKey("source_type", "source_id")
    target_type = models.ForeignKey(ContentType, on_delete=models.CASCADE, related_name="ncm_certificate_target_links")
    target_id = models.PositiveBigIntegerField()
    target_object = GenericForeignKey("target_type", "target_id")
    relation = models.CharField(max_length=32, choices=LinkRelationChoices, default=LinkRelationChoices.RELATED)
    origin = models.CharField(max_length=32, choices=LinkOriginChoices, default=LinkOriginChoices.MANUAL)
    active = models.BooleanField(default=True)
    note = models.CharField(max_length=255, blank=True)

    class Meta:
        ordering = ("source_type", "source_id", "relation")
        constraints = (
            models.UniqueConstraint(
                fields=("source_type", "source_id", "target_type", "target_id", "relation"),
                name="netbox_certificates_unique_artifact_link",
            ),
        )

    def __str__(self):
        return f"{self.source_object} -> {self.target_object} ({self.get_relation_display()})"

    @classmethod
    def for_object(cls, obj):
        ct = ContentType.objects.get_for_model(obj, for_concrete_model=False)
        return cls.objects.filter(
            models.Q(source_type=ct, source_id=obj.pk) | models.Q(target_type=ct, target_id=obj.pk),
            active=True,
        )






def delete_empty_bundles():
    empty_bundles = (
        Bundle.objects.filter(
            certificate__isnull=True,
            private_key__isnull=True,
            csr__isnull=True,
            chain_certificates__isnull=True,
        )
        .distinct()
    )
    for bundle in empty_bundles:
        bundle.delete()


@receiver(post_delete, sender=Certificate)
@receiver(post_delete, sender=PrivateKey)
@receiver(post_delete, sender=CSR)
def cleanup_empty_bundles_after_member_delete(sender, instance, **kwargs):
    delete_empty_bundles()

from .activity import PrivateKeyAccessRecord, ServiceCheckRecord, RevocationCheckRecord

# Public management models. Imported after the established cryptographic
# model classes to preserve their implementation and avoid circular initialization.
from .operational_models import (
    AlertChannel,
    AlertEvent,
    AlertRule,

    HealthFinding,
    ObjectLink,
    Service,
)
