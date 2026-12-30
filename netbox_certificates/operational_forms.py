from tenancy.models import Contact, ContactGroup
from .constants import WEBHOOK_METHOD_CHOICES
from .labels import AcronymFormMixin
from .validation import OptionalObjectJSONField, validate_endpoint_url, validate_headers, mattermost_errors
from django import forms
from urllib.parse import urlsplit
from django.utils.html import format_html_join
from django.utils.safestring import mark_safe
from django.contrib.contenttypes.models import ContentType
from netbox.forms import PrimaryModelBulkEditForm, PrimaryModelFilterSetForm, PrimaryModelForm
from netbox.models import NetBoxModel
from netbox.models.features import model_is_public
from utilities.forms import add_blank_choice
from utilities.forms.fields import DynamicModelChoiceField, DynamicModelMultipleChoiceField
from .filter_fields import OptionalMultipleChoiceField
from utilities.forms.rendering import FieldSet

from .operational_choices import (
    AlertChannelTypeChoices,
    AlertEventStatusChoices,
    FindingSeverityChoices,
    FindingStatusChoices,
    ServiceCriticalityChoices,
    ServiceEnvironmentChoices,
    ServiceStatusChoices,
    ServiceTypeChoices,
)
from .models import ArtifactGroup, Bundle, Certificate, CSR, PrivateKey
from .operational_models import (
    AlertChannel,
    AlertEvent,
    AlertRule,
    HealthFinding,
    ObjectLink,
    Service,
)


class DeploymentTextInput(forms.TextInput):
    """HTML datalist-backed text input: suggested presets without a closed enum."""

    presets = (
        "Generic TLS Endpoint",
        "Website",
        "Nginx",
        "Apache HTTP Server",
        "Microsoft IIS",
        "HAProxy",
        "Traefik",
        "Caddy",
        "Kubernetes Ingress",
        "Kubernetes TLS Secret",
        "OpenShift Route",
        "F5 BIG-IP",
        "Citrix ADC",
        "Cloud Load Balancer",
        "API Gateway",
        "Mail Server",
        "Database",
        "VPN Gateway",
        "Repository",
        "Container Registry",
        "Application",
    )

    def __init__(self, attrs=None):
        attrs = dict(attrs or {})
        attrs.setdefault("list", "nbcert-deployment-presets")
        super().__init__(attrs=attrs)

    def render(self, name, value, attrs=None, renderer=None):
        input_html = super().render(name, value, attrs=attrs, renderer=renderer)
        options = format_html_join("", '<option value="{}"></option>', ((value,) for value in self.presets))
        return mark_safe(f'{input_html}<datalist id="nbcert-deployment-presets">{options}</datalist>')


class JSONListField(forms.JSONField):
    def clean(self, value):
        value = super().clean(value)
        if value in (None, ""):
            return []
        if not isinstance(value, list):
            raise forms.ValidationError("Enter a JSON list.")
        return value


class LineListField(forms.CharField):
    widget = forms.Textarea

    def prepare_value(self, value):
        return "\n".join(str(item) for item in value) if isinstance(value, list) else value

    def to_python(self, value):
        if isinstance(value, list):
            return value
        return [line.strip() for line in str(value or "").splitlines() if line.strip()]


class ServiceForm(AcronymFormMixin, PrimaryModelForm):
    requested_contact = DynamicModelChoiceField(queryset=Contact.objects.all(), required=False, label="Requester (Contact)")
    requested_contact_group = DynamicModelChoiceField(queryset=ContactGroup.objects.all(), required=False, label="Requester (Contact Group)")
    certificate_check_enabled = forms.BooleanField(required=False, label="Check live certificate",
        help_text="Checks the primary URL (or hostname), using this protocol and SNI. Requires live service checks in Alerts Configuration.")
    deployment = forms.ChoiceField(choices=[(p, p) for p in DeploymentTextInput.presets] + [("custom", "Custom deployment")])
    custom_deployment = forms.CharField(required=False, max_length=120, label="Custom deployment name")
    protocol = forms.ChoiceField(choices=[(p, p.upper()) for p in ("https", "tls", "ldaps", "smtps", "imaps", "pop3s", "mqtts", "postgresql", "mysql")])
    port = forms.IntegerField(required=False, min_value=1, max_value=65535, help_text="Leave blank to use the URL port or the protocol default.")
    groups = DynamicModelMultipleChoiceField(queryset=ArtifactGroup.objects.all(), required=False)
    certificates = DynamicModelMultipleChoiceField(queryset=Certificate.objects.all(), required=False)
    private_keys = DynamicModelMultipleChoiceField(queryset=PrivateKey.objects.all(), required=False)
    csrs = DynamicModelMultipleChoiceField(queryset=CSR.objects.all(), required=False)
    bundles = DynamicModelMultipleChoiceField(queryset=Bundle.objects.all(), required=False)
    additional_urls = LineListField(required=False, help_text="One URL per line.", widget=forms.Textarea(attrs={"rows": 3}))

    fieldsets = (FieldSet("name", "status", "service_type", "other_type", "environment", "criticality", name="Service"),
        FieldSet("deployment", "custom_deployment", name="Deployment"),
        FieldSet("protocol", "primary_url", "additional_urls", "hostname", "port", "sni_name", "certificate_check_enabled", "check_additional_urls", name="Endpoints"),
        FieldSet("external_reference", "contact", "enabled", name="Management"),
        FieldSet("requested_contact", "requested_contact_group", name="Requester"),

        FieldSet("groups", "certificates", "private_keys", "csrs", "bundles", name="Relationships"),
        FieldSet("owner", "description", "comments", "tags", name="NetBox"),
    )

    class Meta:
        model = Service
        fields = ("requested_contact", "requested_contact_group",
            "name", "status", "service_type", "other_type", "deployment", "environment",
            "protocol", "primary_url", "additional_urls", "hostname", "port", "sni_name",
            "criticality", "external_reference", "contact", "enabled", "certificate_check_enabled", "check_additional_urls",
            "groups", "certificates", "private_keys", "csrs", "bundles",
            "owner", "description", "comments", "tags",
        )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if self.instance.pk:
            for name in ("deployment", "protocol"):
                value = getattr(self.instance, name)
                if value not in dict(self.fields[name].choices):
                    self.fields[name].choices = [*self.fields[name].choices, (value, value)]
        else:
            self.initial["port"] = None
        self.fields["primary_url"].help_text = "Enter the service URL; hostname and SNI are filled from it when left blank."

    def clean(self):
        # NetBox's CheckLastUpdatedMixin validates in place and returns None.
        super().clean()
        cleaned = self.cleaned_data
        if cleaned.get("deployment") == "custom":
            if not cleaned.get("custom_deployment"):
                self.add_error("custom_deployment", "Enter a deployment name.")
            cleaned["deployment"] = cleaned.get("custom_deployment") or "Generic TLS Endpoint"
        parsed = urlsplit(cleaned.get("primary_url") or "")
        if not cleaned.get("hostname"):
            cleaned["hostname"] = parsed.hostname or ""
        if not cleaned.get("sni_name"):
            cleaned["sni_name"] = cleaned.get("hostname") or ""
        if not cleaned.get("port"):
            defaults = {"https": 443, "tls": 443, "ldaps": 636, "smtps": 465, "imaps": 993,
                        "pop3s": 995, "mqtts": 8883, "postgresql": 5432, "mysql": 3306}
            try:
                cleaned["port"] = parsed.port or defaults.get(cleaned.get("protocol"), 443)
            except ValueError:
                self.add_error("primary_url", "The URL port must be between 1 and 65535.")
        return cleaned


class ServiceBulkEditForm(AcronymFormMixin, PrimaryModelBulkEditForm):
    requested_contact = DynamicModelChoiceField(queryset=Contact.objects.all(), required=False, label="Requester (Contact)")
    requested_contact_group = DynamicModelChoiceField(queryset=ContactGroup.objects.all(), required=False, label="Requester (Contact Group)")
    certificate_check_enabled = forms.NullBooleanField(required=False, label="Check live certificate")
    status = forms.ChoiceField(choices=add_blank_choice(ServiceStatusChoices), required=False)
    service_type = forms.ChoiceField(choices=add_blank_choice(ServiceTypeChoices), required=False)
    other_type = forms.CharField(required=False)
    deployment = forms.CharField(required=False, widget=DeploymentTextInput())
    environment = forms.ChoiceField(choices=add_blank_choice(ServiceEnvironmentChoices), required=False)
    protocol = forms.CharField(required=False)
    primary_url = forms.URLField(required=False)
    additional_urls = forms.JSONField(required=False)
    port = forms.IntegerField(min_value=1, max_value=65535, required=False)
    sni_name = forms.CharField(required=False)
    hostname = forms.CharField(required=False)
    criticality = forms.ChoiceField(choices=add_blank_choice(ServiceCriticalityChoices), required=False)
    external_reference = forms.CharField(required=False)
    contact = forms.CharField(required=False)
    enabled = forms.NullBooleanField(required=False)
    groups = DynamicModelMultipleChoiceField(queryset=ArtifactGroup.objects.all(), required=False)
    certificates = DynamicModelMultipleChoiceField(queryset=Certificate.objects.all(), required=False)
    private_keys = DynamicModelMultipleChoiceField(queryset=PrivateKey.objects.all(), required=False)
    csrs = DynamicModelMultipleChoiceField(queryset=CSR.objects.all(), required=False)
    bundles = DynamicModelMultipleChoiceField(queryset=Bundle.objects.all(), required=False)

    model = Service
    fieldsets = (FieldSet("requested_contact", "requested_contact_group", name="Requester"),
        FieldSet("status", "service_type", "other_type", "deployment", "environment", "criticality"),
        FieldSet("protocol", "primary_url", "additional_urls", "hostname", "port", "sni_name", "certificate_check_enabled", "check_additional_urls", name="Endpoints"),
        FieldSet("external_reference", "contact", "enabled", name="Management"),
        FieldSet("groups", "certificates", "private_keys", "csrs", "bundles", name="Relationships"),
        FieldSet("description", name="NetBox"),
    )
    nullable_fields = ("requested_contact", "requested_contact_group",
        "other_type", "primary_url", "additional_urls", "hostname", "sni_name", "external_reference", "contact",
        "description", "comments",
    )


class ServiceFilterForm(AcronymFormMixin, PrimaryModelFilterSetForm):
    requested_contact_id = DynamicModelMultipleChoiceField(queryset=Contact.objects.all(), required=False, label="Requester (Contact)")
    requested_contact_group_id = DynamicModelMultipleChoiceField(queryset=ContactGroup.objects.all(), required=False, label="Requester (Contact Group)")
    certificate_check_enabled = forms.NullBooleanField(required=False, label="Check live certificate")
    model = Service
    q = forms.CharField(required=False, label="Search")
    status = forms.MultipleChoiceField(choices=ServiceStatusChoices, required=False)
    service_type = forms.MultipleChoiceField(choices=ServiceTypeChoices, required=False)
    deployment = forms.CharField(required=False)
    environment = forms.MultipleChoiceField(choices=ServiceEnvironmentChoices, required=False)
    criticality = forms.MultipleChoiceField(choices=ServiceCriticalityChoices, required=False)
    protocol = forms.CharField(required=False)
    primary_url = forms.CharField(required=False)
    additional_url = forms.CharField(required=False)
    hostname = forms.CharField(required=False)
    port = forms.IntegerField(required=False)
    sni_name = forms.CharField(required=False)
    external_reference = forms.CharField(required=False)
    contact = forms.CharField(required=False)
    enabled = forms.NullBooleanField(required=False)
    groups_id = DynamicModelMultipleChoiceField(queryset=ArtifactGroup.objects.all(), required=False)
    certificate_id = DynamicModelMultipleChoiceField(queryset=Certificate.objects.all(), required=False)
    private_key_id = DynamicModelMultipleChoiceField(queryset=PrivateKey.objects.all(), required=False)
    csr_id = DynamicModelMultipleChoiceField(queryset=CSR.objects.all(), required=False)
    bundle_id = DynamicModelMultipleChoiceField(queryset=Bundle.objects.all(), required=False)

    fieldsets = (
        FieldSet("requested_contact_id", "requested_contact_group_id", name="Requester"),
        FieldSet("q"),
        FieldSet("status", "service_type", "deployment", "environment", "criticality", "enabled", "certificate_check_enabled"),
        FieldSet("protocol", "primary_url", "additional_url", "hostname", "port", "sni_name", name="Endpoints"),
        FieldSet("external_reference", "contact", name="Management"),
        FieldSet("groups_id", "certificate_id", "private_key_id", "csr_id", "bundle_id", name="Relationships"),
    )


class HealthFindingBulkEditForm(AcronymFormMixin, PrimaryModelBulkEditForm):
    # Health evidence/severity is generated by the analysis engine. Operators can
    # manage workflow state and NetBox metadata, but cannot falsify the finding.
    status = forms.ChoiceField(choices=add_blank_choice(FindingStatusChoices), required=False)

    model = HealthFinding
    fieldsets = (FieldSet("status", "description"),)
    nullable_fields = ("description", "comments")


class HealthFindingForm(AcronymFormMixin, PrimaryModelForm):
    class Meta:
        model = HealthFinding
        fields = ("status", "description", "comments", "tags")

    def save(self, commit=True):
        from django.utils import timezone
        instance = super().save(commit=False)
        instance.resolved_at = (instance.resolved_at or timezone.now()) if instance.status == "resolved" else None
        if commit:
            instance.save()
            self.save_m2m()
        return instance


class HealthFindingFilterForm(AcronymFormMixin, forms.Form):
    """Simple filters for the dashboard, without NetBox lookup modifier widgets."""
    model = HealthFinding
    q = forms.CharField(required=False, label="Search", widget=forms.TextInput(attrs={"class": "form-control", "placeholder": "Summary, code, or category"}))
    severity = OptionalMultipleChoiceField(choices=FindingSeverityChoices, required=False, widget=forms.SelectMultiple(attrs={"class": "form-select"}))
    status = OptionalMultipleChoiceField(choices=FindingStatusChoices, required=False, widget=forms.SelectMultiple(attrs={"class": "form-select"}))
    category = forms.CharField(required=False, widget=forms.TextInput(attrs={"class": "form-control"}))
    code = forms.CharField(required=False, widget=forms.TextInput(attrs={"class": "form-control"}))


class ObjectIDChoiceField(DynamicModelChoiceField):
    """Use a named object picker for a GenericForeignKey's integer column."""
    def to_python(self, value):
        obj = super().to_python(value)
        return obj.pk if obj is not None else None


class ObjectLinkForm(AcronymFormMixin, PrimaryModelForm):
    source_type = forms.ModelChoiceField(queryset=ContentType.objects.none())
    target_type = forms.ModelChoiceField(queryset=ContentType.objects.none())

    def __init__(self, *args, user=None, **kwargs):
        self.user = user
        super().__init__(*args, **kwargs)
        public_ids = []
        for content_type in ContentType.objects.all():
            model = content_type.model_class()
            if (
                model is not None
                and isinstance(model, type)
                and issubclass(model, NetBoxModel)
                and model_is_public(model)
            ):
                public_ids.append(content_type.pk)
        queryset = ContentType.objects.filter(pk__in=public_ids).order_by("app_label", "model")
        self.fields["source_type"].queryset = queryset
        self.fields["target_type"].queryset = queryset
        from utilities.forms.widgets import HTMXSelect
        from .permissions import action_queryset
        for prefix in ("source", "target"):
            type_field, object_field = f"{prefix}_type", f"{prefix}_object_id"
            self.fields[type_field].widget = HTMXSelect(attrs={
                "hx-on::config-request": f"event.detail.parameters['{object_field}'] = ''",
            })
            self.fields[type_field].widget.choices = self.fields[type_field].choices
            selected = self.data.get(type_field) if self.is_bound else self.initial.get(type_field)
            try:
                content_type = queryset.filter(pk=selected).first() if selected else None
            except (TypeError, ValueError):
                content_type = None
            objects = Certificate.objects.none()
            if content_type:
                model = content_type.model_class()
                objects = action_queryset(model, user) if user is not None else model.objects.all()
            self.fields[object_field] = ObjectIDChoiceField(queryset=objects, label=f"{prefix.capitalize()} object")
            if content_type is None:
                self.fields[object_field].widget.attrs["disabled"] = True

    def clean(self):
        from .permissions import action_queryset
        super().clean()
        data = self.cleaned_data
        if self.user:
            for prefix in ("source", "target"):
                content_type = data.get(f"{prefix}_type")
                object_id = data.get(f"{prefix}_object_id")
                if content_type and object_id:
                    model = content_type.model_class()
                    if not action_queryset(model, self.user).filter(pk=object_id).exists():
                        self.add_error(f"{prefix}_object_id", "The selected object does not exist or is not visible to you.")
        return data

    class Meta:
        model = ObjectLink
        fields = (
            "source_type", "source_object_id", "target_type", "target_object_id",
            "relationship", "label", "enabled", "owner", "description", "comments", "tags",
        )


class ObjectLinkBulkEditForm(AcronymFormMixin, PrimaryModelBulkEditForm):
    relationship = forms.CharField(required=False)
    label = forms.CharField(required=False)
    enabled = forms.NullBooleanField(required=False)

    model = ObjectLink
    fieldsets = (FieldSet("relationship", "label", "enabled", "description"),)
    nullable_fields = ("label", "description", "comments")


class ObjectLinkFilterForm(AcronymFormMixin, PrimaryModelFilterSetForm):
    model = ObjectLink
    q = forms.CharField(required=False)
    automatic = forms.NullBooleanField(required=False)
    source_type_id = forms.ModelMultipleChoiceField(queryset=ContentType.objects.all(), required=False)
    source_object_id = forms.IntegerField(required=False)
    target_type_id = forms.ModelMultipleChoiceField(queryset=ContentType.objects.all(), required=False)
    target_object_id = forms.IntegerField(required=False)
    relationship = forms.CharField(required=False)
    label = forms.CharField(required=False)
    enabled = forms.NullBooleanField(required=False)


class AlertChannelForm(AcronymFormMixin, PrimaryModelForm):
    retry_attempts = forms.IntegerField(required=False, min_value=1, max_value=3, initial=2)
    retry_backoff_seconds = forms.IntegerField(required=False, min_value=0, max_value=10, initial=2)

    def clean_retry_attempts(self):
        value = self.cleaned_data.get("retry_attempts")
        return 2 if value is None else value

    def clean_retry_backoff_seconds(self):
        value = self.cleaned_data.get("retry_backoff_seconds")
        return 2 if value is None else value

    mattermost_timeout = forms.IntegerField(required=False, min_value=1, max_value=60, initial=15)

    def clean_mattermost_timeout(self):
        return self.cleaned_data.get("mattermost_timeout") or 15

    mattermost_token = forms.CharField(required=False, widget=forms.PasswordInput(render_value=False))
    recipients = JSONListField(required=False)
    smtp_password = forms.CharField(
        required=False,
        widget=forms.PasswordInput(render_value=False),
        help_text="Leave blank while editing to preserve the existing encrypted password.",
    )
    webhook_url = forms.URLField(required=False, widget=forms.PasswordInput(render_value=False),
                                 help_text="Leave blank to keep the saved URL.")
    webhook_headers = OptionalObjectJSONField(required=False)
    clear_webhook_headers = forms.BooleanField(required=False, label="Remove saved headers")

    fieldsets = (
        FieldSet("name", "enabled", "channel_type", "retry_attempts", "retry_backoff_seconds"),
        FieldSet(
            "recipients", "subject_prefix", "smtp_host", "smtp_port", "smtp_username", "smtp_password",
            "smtp_use_tls", "smtp_use_ssl", "smtp_verify_tls", "from_email",
            name="SMTP",
        ),
        FieldSet("webhook_method", "webhook_url", "webhook_headers", "clear_webhook_headers", "webhook_verify_tls", name="Webhook"),
        FieldSet("mattermost_url", "mattermost_channel_id", "mattermost_token", "mattermost_verify_tls", "mattermost_ca_bundle", "mattermost_timeout", "mattermost_mentions", name="Mattermost"),
        FieldSet("owner", "description", "comments", "tags", name="NetBox"),
    )

    class Meta:
        model = AlertChannel
        fields = (
            "name", "enabled", "channel_type", "recipients", "retry_attempts", "retry_backoff_seconds",
            "smtp_host", "smtp_port", "smtp_username", "smtp_password",
            "smtp_use_tls", "smtp_use_ssl", "smtp_verify_tls", "webhook_verify_tls", "from_email",
            "webhook_method", "webhook_url", "webhook_headers", "subject_prefix",
            "mattermost_url", "mattermost_channel_id", "mattermost_token", "mattermost_verify_tls", "mattermost_ca_bundle", "mattermost_timeout", "mattermost_mentions",
            "owner", "description", "comments", "tags",
        )

    DESTINATION_FIELDS = {
        "email": ("recipients", "subject_prefix", "smtp_host", "smtp_port", "smtp_username", "smtp_password", "smtp_use_tls", "smtp_use_ssl", "smtp_verify_tls", "from_email"),
        "webhook": ("webhook_method", "webhook_url", "webhook_headers", "clear_webhook_headers", "webhook_verify_tls"),
        "mattermost": ("mattermost_url", "mattermost_channel_id", "mattermost_token", "mattermost_verify_tls", "mattermost_ca_bundle", "mattermost_timeout", "mattermost_mentions"),
    }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["smtp_use_tls"].label = "Use STARTTLS (usually port 587)"
        self.fields["smtp_use_ssl"].label = "Use implicit TLS (usually port 465)"
        self.fields["mattermost_url"].help_text = "HTTPS server URL, without /api/v4 or a webhook path."
        self.fields["mattermost_channel_id"].help_text = "Copy the 26-character ID from the channel information panel."
        self.fields["mattermost_token"].help_text = "Use a bot token. Leave blank to keep the saved token for this server."
        self.fields["mattermost_mentions"].help_text = "Optional mentions to notify. Test messages omit mentions."
        self.fields["retry_attempts"].help_text = "Total attempts per delivery, including the first attempt (1–3)."
        self.fields["smtp_host"].help_text = "Mail server hostname or IP address, without a URL scheme."
        self.fields["channel_type"].help_text = "One destination method per channel. A rule can send to multiple channels."
        if self.is_bound:
            selected = self.data.get(self.add_prefix("channel_type"))
            for method, names in self.DESTINATION_FIELDS.items():
                if method != selected:
                    for name in names:
                        self.fields[name].disabled = True
                        self.fields[name].required = False


    def clean(self):
        super().clean()
        cleaned = self.cleaned_data
        for field, validator in (("webhook_url", lambda value: validate_endpoint_url(value, http_only=True)), ("webhook_headers", validate_headers)):
            if cleaned.get(field):
                try:
                    validator(cleaned[field])
                except forms.ValidationError as exc:
                    self.add_error(field, exc)
        for field, error in mattermost_errors(cleaned, self.instance).items():
            self.add_error(field, error)
        if cleaned.get("channel_type") == AlertChannelTypeChoices.WEBHOOK and not (cleaned.get("webhook_url") or self.instance.webhook_url_encrypted):
            self.add_error("webhook_url", "Webhook URL is required for a webhook channel.")
        if cleaned.get("channel_type") == AlertChannelTypeChoices.EMAIL:
            if not cleaned.get("recipients"):
                self.add_error("recipients", "At least one recipient is required for an email channel.")
            if not cleaned.get("smtp_host"):
                self.add_error("smtp_host", "SMTP host is required for an email channel.")
            if cleaned.get("smtp_use_tls") and cleaned.get("smtp_use_ssl"):
                self.add_error("smtp_use_ssl", "TLS and SSL cannot both be enabled.")
        return cleaned

    def save(self, commit=True):
        from .services.encryption import encrypt_json, encrypt_text
        instance = super().save(commit=False)
        if self.cleaned_data.get("channel_type") == "mattermost" and self.cleaned_data.get("mattermost_token"):
            instance.mattermost_token_encrypted = encrypt_text(self.cleaned_data["mattermost_token"])
        submitted_password = self.cleaned_data.get("smtp_password", "")
        if instance.channel_type == "email" and submitted_password:
            instance.smtp_password_encrypted = encrypt_text(submitted_password)
        if instance.channel_type == "webhook":
            if self.cleaned_data.get("webhook_url"):
                instance.webhook_url_encrypted = encrypt_text(self.cleaned_data["webhook_url"])
            if self.cleaned_data.get("clear_webhook_headers"):
                instance.webhook_headers_encrypted = ""
            elif self.cleaned_data.get("webhook_headers") is not None:
                instance.webhook_headers_encrypted = encrypt_json(self.cleaned_data["webhook_headers"])
        if commit:
            instance.save()
            self.save_m2m()
        return instance


class AlertChannelBulkEditForm(AcronymFormMixin, PrimaryModelBulkEditForm):
    webhook_method = forms.ChoiceField(choices=[("", "---------"), *WEBHOOK_METHOD_CHOICES], required=False)
    enabled = forms.NullBooleanField(required=False)
    subject_prefix = forms.CharField(required=False)
    recipients = forms.JSONField(required=False)
    smtp_host = forms.CharField(required=False)
    smtp_port = forms.IntegerField(min_value=1, max_value=65535, required=False)
    smtp_username = forms.CharField(required=False)
    smtp_use_tls = forms.NullBooleanField(required=False)
    smtp_use_ssl = forms.NullBooleanField(required=False)
    from_email = forms.EmailField(required=False)

    model = AlertChannel
    fieldsets = (
        FieldSet("enabled", "subject_prefix"),
        FieldSet("recipients", "smtp_host", "smtp_port", "smtp_username", "smtp_use_tls", "smtp_use_ssl", "from_email", name="SMTP"),
        FieldSet("webhook_method", name="Webhook"),
        FieldSet("description"),
    )
    nullable_fields = ("description", "comments")


class AlertChannelFilterForm(AcronymFormMixin, PrimaryModelFilterSetForm):
    webhook_method = forms.MultipleChoiceField(choices=WEBHOOK_METHOD_CHOICES, required=False)
    model = AlertChannel
    q = forms.CharField(required=False)
    enabled = forms.NullBooleanField(required=False)
    channel_type = forms.MultipleChoiceField(choices=AlertChannelTypeChoices, required=False)
    recipients = forms.CharField(required=False)
    smtp_host = forms.CharField(required=False)
    smtp_port = forms.IntegerField(required=False)
    smtp_username = forms.CharField(required=False)
    smtp_use_tls = forms.NullBooleanField(required=False)
    smtp_use_ssl = forms.NullBooleanField(required=False)
    from_email = forms.CharField(required=False)
    subject_prefix = forms.CharField(required=False)


class AlertRuleForm(AcronymFormMixin, PrimaryModelForm):
    finding_codes = JSONListField(required=False)
    severities = JSONListField(required=False)
    statuses = JSONListField(required=False)
    tag_names = JSONListField(required=False)
    owner_ids = JSONListField(required=False)
    channels = DynamicModelMultipleChoiceField(queryset=AlertChannel.objects.all(), required=False)
    services = DynamicModelMultipleChoiceField(queryset=Service.objects.all(), required=False)
    groups = DynamicModelMultipleChoiceField(queryset=ArtifactGroup.objects.all(), required=False)

    fieldsets = (
        FieldSet("finding_codes", "name", "enabled", "channels", name="Alert conditions and destinations"),
        FieldSet("cooldown_minutes", "repeat_minutes", "notify_on_recovery", name="Delivery timing"),
        FieldSet("severities", "statuses", "tag_names", "owner_ids", "services", "groups", name="Optional filters"),
        FieldSet("owner", "description", "comments", "tags", name="NetBox"),
    )

    def __init__(self, *args, **kwargs):
        from .finding_catalog import DEFAULT_CONDITIONS, selected_codes
        super().__init__(*args, **kwargs)
        self.initial["finding_codes"] = selected_codes(self.instance) if self.instance.pk else DEFAULT_CONDITIONS
        self.fields["finding_codes"].required = True
        self.fields["finding_codes"].label = "Send an alert for"
        self.fields["finding_codes"].help_text = "Any selected condition can trigger the rule. Extended conditions require Run extended checks in Monitoring & expiration."
        self.fields["name"].required = False
        self.fields["name"].help_text = "Leave blank to use the selected condition names."
        self.fields["channels"].help_text = "Select one or more enabled destinations."
        self.fields["statuses"].help_text = "Choose active or acknowledged findings. Use the recovery option for resolved findings."
        if self.instance.object_types:
            self.fields["clear_legacy_scope"] = forms.BooleanField(
                required=False, label="Remove the legacy object filter",
                help_text="This older rule is limited to " + ", ".join(map(str, self.instance.object_types)),
            )
            self.fieldsets += (FieldSet("clear_legacy_scope", name="Existing rule scope"),)
        self.fields["cooldown_minutes"].help_text = "Minimum 15 minutes. The longer of cooldown and repeat interval applies."
        self.fields["notify_on_recovery"].help_text = "Send one recovery to each destination that received the alert."
        self.fields["repeat_minutes"].help_text = "Set to 0 to send once per occurrence."

    def clean(self):
        from .finding_catalog import rule_title, selected_codes
        super().clean()
        data = self.cleaned_data
        codes = data.get("finding_codes")
        if codes:
            previous = selected_codes(self.instance)
            if not data.get("name") or (previous and data["name"] == rule_title(previous)):
                data["name"] = rule_title(codes)
            self.instance.categories = []
        if data.get("clear_legacy_scope"):
            self.instance.object_types = []
        if data.get("enabled") and not any(channel.enabled for channel in data.get("channels") or ()):
            self.add_error("channels", "Select at least one enabled channel or disable this rule.")
        return data

    class Meta:
        model = AlertRule
        fields = (
            "name", "enabled", "finding_codes", "severities", "statuses",
            "tag_names", "owner_ids",
            "cooldown_minutes", "repeat_minutes", "notify_on_recovery",
            "channels", "services", "groups", "owner", "description", "comments", "tags",
        )


class AlertRuleBulkEditForm(AcronymFormMixin, PrimaryModelBulkEditForm):
    enabled = forms.NullBooleanField(required=False)
    finding_codes = forms.JSONField(required=False)
    severities = forms.JSONField(required=False)
    statuses = forms.JSONField(required=False)
    tag_names = forms.JSONField(required=False)
    owner_ids = forms.JSONField(required=False)
    cooldown_minutes = forms.IntegerField(min_value=15, max_value=5256000, required=False)
    repeat_minutes = forms.IntegerField(min_value=0, max_value=5256000, required=False)
    notify_on_recovery = forms.NullBooleanField(required=False)
    channels = DynamicModelMultipleChoiceField(queryset=AlertChannel.objects.all(), required=False)
    services = DynamicModelMultipleChoiceField(queryset=Service.objects.all(), required=False)
    groups = DynamicModelMultipleChoiceField(queryset=ArtifactGroup.objects.all(), required=False)

    model = AlertRule
    fieldsets = (
        FieldSet("enabled", "finding_codes", "severities", "statuses", "tag_names", "owner_ids", name="Finding Scope"),
        FieldSet("cooldown_minutes", "repeat_minutes", "notify_on_recovery", name="Timing"),
        FieldSet("channels", "services", "groups", name="Scope"),
        FieldSet("description"),
    )
    nullable_fields = ("description", "comments")


class AlertRuleFilterForm(AcronymFormMixin, PrimaryModelFilterSetForm):
    model = AlertRule
    q = forms.CharField(required=False)
    enabled = forms.NullBooleanField(required=False)
    finding_codes = forms.CharField(required=False)
    categories = forms.CharField(required=False)
    severities = forms.CharField(required=False)
    statuses = forms.CharField(required=False)
    tag_names = forms.CharField(required=False)
    owner_ids = forms.CharField(required=False)
    cooldown_minutes = forms.IntegerField(required=False)
    repeat_minutes = forms.IntegerField(required=False)
    notify_on_recovery = forms.NullBooleanField(required=False)
    channel_id = DynamicModelMultipleChoiceField(queryset=AlertChannel.objects.all(), required=False)
    service_id = DynamicModelMultipleChoiceField(queryset=Service.objects.all(), required=False)
    group_id = DynamicModelMultipleChoiceField(queryset=ArtifactGroup.objects.all(), required=False)


class AlertEventBulkEditForm(AcronymFormMixin, PrimaryModelBulkEditForm):
    model = AlertEvent
    fieldsets = (FieldSet("description"),)
    nullable_fields = ("description", "comments")


class AlertEventFilterForm(AcronymFormMixin, PrimaryModelFilterSetForm):
    model = AlertEvent
    q = forms.CharField(required=False)
    status = forms.ChoiceField(required=False, choices=[("", "All statuses"), *AlertEventStatusChoices])
    error = forms.CharField(required=False)
    rule_id = DynamicModelMultipleChoiceField(queryset=AlertRule.objects.all(), required=False)
    channel_id = DynamicModelMultipleChoiceField(queryset=AlertChannel.objects.all(), required=False)
    finding_id = DynamicModelMultipleChoiceField(queryset=HealthFinding.objects.all(), required=False)
