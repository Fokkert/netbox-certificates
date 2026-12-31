"""Backward-compatible alert policy and default delivery API."""
from django import forms
from django.core.exceptions import ValidationError as DjangoValidationError
from drf_spectacular.utils import extend_schema
from rest_framework import serializers
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from .access import PluginAPIView

from ..alert_settings import AlertSettingsForm, POLICY_FIELDS
from ..operational_models import AlertSettings
from ..services.alerts import send_test_channel
from ..services.encryption import SecretConfigurationError
from .views import _require_sensitive_token


SECRET_FIELDS = {"smtp_password", "webhook_url", "webhook_headers"}


class AlertSettingsSerializer(serializers.Serializer):
    def get_fields(self):
        fields = {}
        for name, field in AlertSettingsForm(policy_fields=True).fields.items():
            options = {"required": False, "label": field.label, "help_text": field.help_text,
                       "write_only": name in SECRET_FIELDS or name in {"clear_smtp_password", "clear_webhook_headers"}}
            if isinstance(field, forms.BooleanField):
                output = serializers.BooleanField(**options)
            elif isinstance(field, forms.FloatField):
                output = serializers.FloatField(min_value=field.min_value, max_value=field.max_value, allow_null=not field.required, **options)
            elif isinstance(field, forms.IntegerField):
                output = serializers.IntegerField(min_value=field.min_value, max_value=field.max_value, allow_null=not field.required, **options)
            elif name == "finding_codes":
                from ..finding_catalog import FINDING_CODES
                output = serializers.ListField(child=serializers.ChoiceField(choices=FINDING_CODES), **options)
            elif isinstance(field, forms.MultipleChoiceField):
                output = serializers.ListField(child=serializers.ChoiceField(choices=list(field.choices)), **options)
            elif isinstance(field, forms.ChoiceField):
                output = serializers.ChoiceField(choices=list(field.choices), **options)
            elif name == "recipients":
                output = serializers.ListField(child=serializers.EmailField(), **options)
            elif name == "webhook_headers" or isinstance(field, forms.JSONField):
                output = serializers.JSONField(allow_null=True, **options)
            else:
                output = serializers.CharField(allow_blank=not field.required, trim_whitespace=name != "smtp_password", **options)
            fields[name] = output
        fields["smtp_password_configured"] = serializers.BooleanField(read_only=True)
        fields["webhook_configured"] = serializers.BooleanField(read_only=True)
        return fields

    @staticmethod
    def values(config):
        form = AlertSettingsForm(config=config, policy_fields=True)
        return {name: form.initial.get(name, field.initial if field.initial is not None else
                                     False if isinstance(field, forms.BooleanField) else
                                     [] if isinstance(field, forms.MultipleChoiceField) or name == "recipients" else
                                     None if isinstance(field, (forms.JSONField, forms.IntegerField)) else "")
                for name, field in form.fields.items()}

    def to_representation(self, config):
        data = self.values(config)
        for name in SECRET_FIELDS | {"clear_smtp_password", "clear_webhook_headers"}:
            data.pop(name, None)
        data["smtp_password_configured"] = bool(config and config.email_channel and config.email_channel.smtp_password_encrypted)
        data["webhook_configured"] = bool(config and config.webhook_channel and config.webhook_channel.webhook_url_encrypted)
        return data

    def validate(self, attrs):
        config = self.context.get("config")
        data = {**self.values(config), **attrs}
        if "repeat_minutes" in attrs and "repeat_days" not in attrs:
            data["repeat_days"] = None
        self.form = AlertSettingsForm(data, config=config, policy_fields=True, test_method=self.context.get("test_method"))
        if not self.form.is_valid():
            raise serializers.ValidationError(dict(self.form.errors))
        return attrs

    def save(self, **kwargs):
        try:
            return self.form.save(policy_only=not self.context.get("test_method") and set(self.validated_data).issubset(POLICY_FIELDS))
        except (SecretConfigurationError, DjangoValidationError) as exc:
            raise ValidationError({"detail": getattr(exc, "messages", [str(exc)])}) from exc


class AlertSettingsAPIView(PluginAPIView):
    permission_classes = [IsAuthenticated]
    test_method = None

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if not request.user.is_superuser:
            raise PermissionDenied("Global alert settings require a NetBox superuser.")
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            _require_sensitive_token(request)

    @staticmethod
    def config():
        return AlertSettings.objects.select_related("rule", "email_channel", "webhook_channel").first()

    @extend_schema(responses=AlertSettingsSerializer)
    def get(self, request):
        return Response(AlertSettingsSerializer().to_representation(self.config()))

    @extend_schema(request=AlertSettingsSerializer, responses=AlertSettingsSerializer)
    def patch(self, request):
        serializer = AlertSettingsSerializer(data=request.data, context={"config": self.config()})
        serializer.is_valid(raise_exception=True)
        return Response(serializer.to_representation(serializer.save()))

    @extend_schema(request=AlertSettingsSerializer, responses=AlertSettingsSerializer)
    def put(self, request):
        return self.patch(request)


class AlertSettingsTestAPIView(AlertSettingsAPIView):
    http_method_names = ["post", "options"]

    @extend_schema(request=AlertSettingsSerializer, responses={200: serializers.DictField(), 400: serializers.DictField()})
    def post(self, request):
        serializer = AlertSettingsSerializer(data=request.data, context={"config": self.config(), "test_method": self.test_method})
        serializer.is_valid(raise_exception=True)
        config = serializer.save()
        channel = config.email_channel if self.test_method == "email" else config.webhook_channel
        try:
            sample = send_test_channel(channel)
        except Exception as exc:
            from netbox_certificates.services.delivery_errors import diagnostic
            return Response({"detail": f"Settings saved. {diagnostic(exc)}"}, status=400)
        return Response({"detail": f"Test {self.test_method} sent successfully.", "sample": sample})
