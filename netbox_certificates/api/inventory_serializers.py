from django.db import transaction
from rest_framework import serializers
from django.core.exceptions import ValidationError as DjangoValidationError
from ..validation import validate_endpoint_url, validate_headers, mattermost_errors
from netbox.api.serializers import PrimaryModelSerializer
from netbox.models import NetBoxModel
from netbox.models.features import model_is_public

from ..operational_models import (
    AlertChannel,
    AlertEvent,
    AlertRule,
    HealthFinding,
    ObjectLink,
    Service,
)
from ..services.encryption import SecretConfigurationError, encrypt_json, encrypt_text
from ..permissions import action_queryset, object_allowed
from .base_serializers import CertificateSerializer, VisibleRelationshipsMixin


class CACertificateSerializer(CertificateSerializer):
    def validate(self, attrs):
        attrs = super().validate(attrs)
        if not attrs.get("is_ca", getattr(self.instance, "is_ca", False)):
            raise serializers.ValidationError({"material": "Only CA certificates (Basic Constraints CA=true) are accepted."})
        return attrs


class ServiceSerializer(VisibleRelationshipsMixin, PrimaryModelSerializer):
    class Meta:
        model = Service
        fields = ("requested_contact", "requested_contact_group", "monitoring_overrides", "notification_overrides",
            "id", "url", "display_url", "display", "name", "status", "service_type", "other_type",
            "deployment", "environment", "protocol", "primary_url", "additional_urls",
            "hostname", "port", "sni_name", "criticality", "external_reference", "contact",
            "enabled", "certificate_check_enabled", "check_additional_urls", "groups", "certificates", "private_keys", "csrs", "bundles",
            "owner", "description", "comments", "tags", "custom_fields",
            "created", "last_updated",
        )
        brief_fields = ("id", "url", "display_url", "display", "name", "status", "service_type", "hostname")


class ObjectLinkSerializer(VisibleRelationshipsMixin, PrimaryModelSerializer):
    source_display = serializers.SerializerMethodField()
    target_display = serializers.SerializerMethodField()

    class Meta:
        model = ObjectLink
        fields = (
            "id", "url", "display_url", "display", "source_type", "source_object_id", "source_display",
            "target_type", "target_object_id", "target_display", "relationship", "label",
            "automatic", "enabled", "owner", "description", "comments", "tags", "custom_fields",
            "created", "last_updated",
        )
        brief_fields = ("id", "url", "display_url", "display", "relationship", "automatic", "source_display", "target_display")
        read_only_fields = ("automatic",)

    def get_source_display(self, obj):
        return str(obj.source) if object_allowed(getattr(self.context.get("request"), "user", None), obj.source) else None

    def get_target_display(self, obj):
        return str(obj.target) if object_allowed(getattr(self.context.get("request"), "user", None), obj.target) else None

    def validate(self, attrs):
        attrs = super().validate(attrs)
        if self.instance and self.instance.automatic:
            raise serializers.ValidationError("Automatic cryptographic links are managed by reconciliation.")
        source_type = attrs.get("source_type", getattr(self.instance, "source_type", None))
        source_object_id = attrs.get("source_object_id", getattr(self.instance, "source_object_id", None))
        target_type = attrs.get("target_type", getattr(self.instance, "target_type", None))
        target_object_id = attrs.get("target_object_id", getattr(self.instance, "target_object_id", None))

        errors = {}
        endpoints = (
            ("source", source_type, source_object_id),
            ("target", target_type, target_object_id),
        )
        for prefix, content_type, object_id in endpoints:
            model = content_type.model_class() if content_type is not None else None
            if (
                model is None
                or not isinstance(model, type)
                or not issubclass(model, NetBoxModel)
                or not model_is_public(model)
            ):
                errors[f"{prefix}_type"] = "Select a public NetBox/plugin object model."
                continue
            if not object_id or not action_queryset(model, self.context["request"].user).filter(pk=object_id).exists():
                errors[f"{prefix}_object_id"] = "The selected object does not exist or is not visible to you."

        if (
            source_type is not None
            and target_type is not None
            and source_type.pk == target_type.pk
            and source_object_id == target_object_id
        ):
            errors["target_object_id"] = "An object cannot be linked to itself."

        if errors:
            raise serializers.ValidationError(errors)
        return attrs


class HealthFindingSerializer(VisibleRelationshipsMixin, PrimaryModelSerializer):
    affected_display = serializers.SerializerMethodField()
    related_display = serializers.SerializerMethodField()

    def validate(self, attrs):
        if self.instance and "status" in attrs and attrs["status"] != self.instance.status:
            action = {"acknowledged": "acknowledge", "ignored": "ignore", "resolved": "resolve", "active": "change"}[attrs["status"]]
            if not object_allowed(self.context["request"].user, self.instance, action):
                raise serializers.ValidationError({"status": f"{action.capitalize()} permission is required for this finding."})
        return super().validate(attrs)

    class Meta:
        model = HealthFinding
        fields = (
            "id", "url", "display_url", "display", "code", "category", "severity", "status",
            "object_type", "object_id", "affected_display",
            "related_type", "related_object_id", "related_display",
            "summary", "details", "evidence", "fingerprint",
            "first_detected", "last_detected", "occurrence_count", "resolved_at",
            "owner", "description", "comments", "tags", "custom_fields",
            "created", "last_updated",
        )
        brief_fields = ("id", "url", "display_url", "display", "severity", "status", "code", "summary")
        read_only_fields = (
            "code", "category", "severity", "object_type", "object_id",
            "related_type", "related_object_id", "summary", "details", "evidence",
            "fingerprint", "first_detected", "last_detected", "occurrence_count", "resolved_at",
        )

    def get_affected_display(self, obj):
        return str(obj.affected_object) if object_allowed(getattr(self.context.get("request"), "user", None), obj.affected_object) else None

    def get_related_display(self, obj):
        return str(obj.related_object) if object_allowed(getattr(self.context.get("request"), "user", None), obj.related_object) else None


class AlertChannelSerializer(VisibleRelationshipsMixin, PrimaryModelSerializer):
    mattermost_token = serializers.CharField(write_only=True, required=False, allow_blank=False)
    smtp_password = serializers.CharField(write_only=True, required=False, allow_blank=True)
    mattermost_token_configured = serializers.SerializerMethodField()
    smtp_password_configured = serializers.SerializerMethodField()
    webhook_url = serializers.URLField(write_only=True, required=False, allow_blank=True)
    webhook_headers = serializers.JSONField(write_only=True, required=False)
    webhook_configured = serializers.SerializerMethodField()

    class Meta:
        model = AlertChannel
        fields = (
            "id", "url", "display_url", "display", "name", "enabled", "channel_type", "recipients", "retry_attempts", "retry_backoff_seconds",
            "smtp_host", "smtp_port", "smtp_username", "smtp_password", "smtp_password_configured",
            "smtp_use_tls", "smtp_use_ssl", "smtp_verify_tls", "webhook_verify_tls", "from_email",
            "webhook_method", "webhook_url", "webhook_headers", "webhook_configured", "subject_prefix",
            "mattermost_url", "mattermost_channel_id", "mattermost_token", "mattermost_token_configured", "mattermost_verify_tls", "mattermost_ca_bundle", "mattermost_timeout", "mattermost_mentions",
            "owner", "description", "comments", "tags", "custom_fields",
            "created", "last_updated",
        )
        brief_fields = ("id", "url", "display_url", "display", "name", "enabled", "channel_type")

    def get_mattermost_token_configured(self, obj):
        return bool(obj.mattermost_token_encrypted)

    def get_smtp_password_configured(self, obj):
        return bool(obj.smtp_password_encrypted)

    def get_webhook_configured(self, obj):
        return bool(obj.webhook_url_encrypted)

    def validate(self, attrs):
        # NetBox runs model.full_clean() here, so write-only transport inputs
        # must become real encrypted model fields before delegating to it.
        errors = mattermost_errors(attrs, self.instance)
        if errors:
            raise serializers.ValidationError(errors)
        mattermost_token = attrs.pop("mattermost_token", None)
        smtp_password = attrs.pop("smtp_password", None)
        webhook_url = attrs.pop("webhook_url", None)
        webhook_headers = attrs.pop("webhook_headers", None)
        for field, value, validator in (("webhook_url", webhook_url, lambda value: validate_endpoint_url(value, http_only=True)), ("webhook_headers", webhook_headers, validate_headers)):
            if value is not None:
                try:
                    validator(value)
                except DjangoValidationError as exc:
                    raise serializers.ValidationError({field: exc.messages}) from exc
        channel_type = attrs.get("channel_type", getattr(self.instance, "channel_type", None))
        recipients = attrs.get("recipients", getattr(self.instance, "recipients", []))
        if channel_type == "email" and not recipients:
            raise serializers.ValidationError({"recipients": "At least one recipient is required for an email channel."})
        if channel_type == "webhook" and not (webhook_url or getattr(self.instance, "webhook_url_encrypted", "")):
            raise serializers.ValidationError({"webhook_url": "Webhook URL is required for a webhook channel."})
        if webhook_headers is not None and (not isinstance(webhook_headers, dict) or any(
            not isinstance(k, str) or not isinstance(v, str) or "\n" in k + v or "\r" in k + v
            for k, v in webhook_headers.items()
        )):
            raise serializers.ValidationError({"webhook_headers": "Enter an object of header names and string values without newlines."})
        try:
            if mattermost_token:
                attrs["mattermost_token_encrypted"] = encrypt_text(mattermost_token)
            if smtp_password:
                attrs["smtp_password_encrypted"] = encrypt_text(smtp_password)
            if webhook_url:
                attrs["webhook_url_encrypted"] = encrypt_text(webhook_url)
            if webhook_headers is not None:
                attrs["webhook_headers_encrypted"] = encrypt_json(webhook_headers)
        except SecretConfigurationError as exc:
            raise serializers.ValidationError({"detail": str(exc)}) from exc
        return super().validate(attrs)

    def create(self, validated_data):
        with transaction.atomic():
            return super().create(validated_data)

    def update(self, instance, validated_data):
        with transaction.atomic():
            return super().update(instance, validated_data)


class AlertRuleSerializer(VisibleRelationshipsMixin, PrimaryModelSerializer):
    def validate(self, attrs):
        from ..finding_catalog import FINDING_CODES, FINDING_CATEGORIES, CONDITIONS
        if attrs.get("object_types") and attrs["object_types"] != getattr(self.instance, "object_types", []):
            raise serializers.ValidationError({"object_types": "Choose finding_codes to target objects. Clear legacy filters with []."})
        if "finding_codes" in attrs:
            attrs.setdefault("categories", [])
        codes = attrs.get("finding_codes", getattr(self.instance, "finding_codes", []))
        categories = attrs.get("categories", getattr(self.instance, "categories", []))
        for key, values, choices in (("finding_codes", codes, FINDING_CODES), ("categories", categories, FINDING_CATEGORIES)):
            if not isinstance(values, list) or any(value not in choices for value in values):
                raise serializers.ValidationError({key: "Select supported alert conditions."})
        if not codes and (self.instance is None or "finding_codes" in attrs):
            raise serializers.ValidationError({"finding_codes": "Select at least one alert condition."})
        if categories and any(not any(code in CONDITIONS[group] for group in categories) for code in codes):
            raise serializers.ValidationError({"categories": "The selected categories exclude a requested condition."})
        if attrs.get("enabled", getattr(self.instance, "enabled", True)):
            if "channels" in attrs:
                has_channel = any(channel.enabled for channel in attrs["channels"])
            else:
                has_channel = self.instance is not None and self.instance.channels.filter(enabled=True).exists()
            if not has_channel:
                raise serializers.ValidationError({"channels": "Select an enabled channel or disable the rule."})
        return super().validate(attrs)

    class Meta:
        model = AlertRule
        fields = (
            "id", "url", "display_url", "display", "name", "enabled", "finding_codes", "categories",
            "severities", "statuses", "object_types", "tag_names", "owner_ids",
            "cooldown_minutes", "repeat_minutes",
            "notify_on_recovery", "channels", "services", "groups",
            "owner", "description", "comments", "tags", "custom_fields",
            "created", "last_updated",
        )
        brief_fields = ("id", "url", "display_url", "display", "name", "enabled")


class AlertEventSerializer(VisibleRelationshipsMixin, PrimaryModelSerializer):
    class Meta:
        model = AlertEvent
        fields = (
            "attempt_count", "last_attempted_at",
            "id", "url", "display_url", "display", "rule", "channel", "finding", "status",
            "delivered_at", "error", "payload_summary", "owner", "description",
            "comments", "tags", "custom_fields", "created", "last_updated",
        )
        brief_fields = ("id", "url", "display_url", "display", "status", "rule", "channel", "finding", "created")
        read_only_fields = ("rule", "channel", "finding", "status", "delivered_at", "error", "payload_summary", "attempt_count", "last_attempted_at")
