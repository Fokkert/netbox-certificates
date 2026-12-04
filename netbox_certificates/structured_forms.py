"""Typed UI controls for JSON-backed model fields; storage/API formats stay stable."""
import copy
import json
from django import forms
from django.utils.html import format_html, format_html_join
from django.templatetags.static import static


class RowsWidget(forms.Widget):
    template_name = "netbox_certificates/widgets/rows.html"
    def __init__(self, pairs=False, input_type="text", attrs=None, san=False):
        self.pairs, self.input_type, self.san = pairs, input_type, san
        super().__init__(attrs)

    class Media:
        js = ("netbox_certificates/structured_fields.js",)

    def value_from_datadict(self, data, files, name):
        if name in data:  # Existing API/test clients may still submit serialized values.
            return data.get(name)
        def values_for(key):
            if hasattr(data, "getlist"):
                return data.getlist(key)
            value = data.get(key, [])
            return value if isinstance(value, list) else [value]
        values = values_for(name + "_value")
        return list(zip(values_for(name + "_key"), values)) if self.pairs else values

    def value_omitted_from_data(self, data, files, name):
        return not any(key in data for key in (name, name + "_value", name + "_key"))

    def get_context(self, name, value, attrs):
        result = super().get_context(name, value, attrs)
        result["widget"]["rows_html"] = self.render(name, value, attrs)
        return result

    def render(self, name, value, attrs=None, renderer=None):
        if self.san and isinstance(value, str):
            value = [line.partition(":")[::2] for line in value.splitlines() if line.strip()]
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except (ValueError, TypeError):
                value = [value]
        if not isinstance(value, (list, tuple, dict, type(None))):
            value = []
        rows = list((value or {}).items()) if self.pairs and isinstance(value, dict) else list(value or [])
        rows.append(("", "") if self.pairs else "")
        output = []
        for row in rows:
            if self.pairs:
                if not isinstance(row, (list, tuple)) or len(row) != 2:
                    row = ("", str(row))
                key, val = row
                cells = format_html('<input class="form-control" name="{}_key" value="{}" placeholder="Header name" aria-label="Header name"><input class="form-control" name="{}_value" value="{}" placeholder="Header value" aria-label="Header value">', name, key, name, val)
                if self.san:
                    options = format_html_join('', '<option value="{}"{}>{}</option>', ((kind, ' selected' if kind == (key or 'DNS') else '', kind) for kind in ('DNS', 'IP', 'EMAIL', 'URI')))
                    cells = format_html('<select class="form-select w-auto" name="{}_key" aria-label="SAN type">{}</select><input class="form-control" name="{}_value" value="{}" aria-label="SAN value">', name, options, name, val)
            else:
                cells = format_html('<input class="form-control" type="{}" name="{}_value" value="{}" aria-label="{}">', self.input_type, name, row, name.replace("_", " "))
            output.append(format_html('<div class="d-flex gap-2 mb-2" data-entry-row>{}<button class="btn btn-outline-danger" type="button" data-remove-row aria-label="Remove entry">Remove</button></div>', cells))
        return format_html('<div data-entry-list>{}<button class="btn btn-outline-secondary" type="button" data-add-row>Add entry</button></div><script src="{}" defer></script>', format_html_join('', '{}', ((row,) for row in output)), static('netbox_certificates/structured_fields.js'))


class EntriesField(forms.Field):
    def __init__(self, *, pairs=False, item_field=None, preserve_blank=False, legacy_lines=False, **kwargs):
        self.pairs = pairs
        self.preserve_blank = preserve_blank
        self.legacy_lines = legacy_lines
        self.item_field = item_field or forms.CharField()
        super().__init__(widget=RowsWidget(pairs=pairs, input_type="email" if isinstance(self.item_field, forms.EmailField) else "text"), **kwargs)

    def to_python(self, value):
        if value in (None, ""):
            return None if self.pairs or self.preserve_blank else []
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except ValueError:
                if self.legacy_lines:
                    value = value.splitlines()
                else:
                    raise forms.ValidationError("Use the entry fields to add values.")
        if self.preserve_blank and not self.pairs and not value:
            return None
        if self.pairs:
            if isinstance(value, dict):
                value = list(value.items())
            if not isinstance(value, (list, tuple, type(None))):
                raise forms.ValidationError("Use header name and value fields.")
            result = {}
            for row in value or []:
                if not isinstance(row, (list, tuple)) or len(row) != 2:
                    raise forms.ValidationError("Use header name and value fields.")
                key, val = row
                key = str(key).strip()
                if not key and not val:
                    continue
                if not key or key in result:
                    raise forms.ValidationError("Each header needs a unique name.")
                result[key] = val
            return None if self.preserve_blank and not result and value else result
        if not isinstance(value, (list, tuple, type(None))):
            raise forms.ValidationError("Use the entry fields to add values.")
        result = [self.item_field.clean(v) for v in value or [] if str(v).strip()]
        return None if self.preserve_blank and not result else result


class SANField(forms.Field):
    widget = RowsWidget(pairs=True, san=True)

    def to_python(self, value):
        if isinstance(value, str):
            value = [line.partition(":")[::2] for line in value.splitlines() if line.strip()]
        from .services.csr import _parse_san, CSRGenerationError
        result = []
        for kind, entry in value or []:
            if not str(entry).strip():
                continue
            if kind not in {"DNS", "IP", "EMAIL", "URI"}:
                raise forms.ValidationError("Select a SAN type.")
            san = f"{kind}:{str(entry).strip()}"
            try:
                _parse_san(san)
            except (CSRGenerationError, ValueError) as exc:
                raise forms.ValidationError(str(exc)) from exc
            result.append(san)
        return "\n".join(result)


class SettingsWidget(forms.MultiWidget):
    template_name = "netbox_certificates/widgets/settings.html"

    def __init__(self, fields):
        self.names = list(fields)
        self.labels = [field.label or name.replace("_", " ").capitalize() for name, field in fields.items()]
        for field in fields.values():
            field.widget.attrs.setdefault("class", "form-select" if isinstance(field.widget, forms.Select) else "form-control")
        super().__init__([field.widget for field in fields.values()])

    def decompress(self, value):
        if isinstance(value, str):
            value = json.loads(value)
        return [(str((value or {})[name]).lower() if isinstance((value or {}).get(name), bool) else (value or {}).get(name)) for name in self.names]

    def get_context(self, name, value, attrs):
        result = super().get_context(name, value, attrs)
        from .labels import display_label
        for widget, label in zip(result["widget"]["subwidgets"], self.labels):
            widget["setting_label"] = display_label(label)
        return result

    def value_from_datadict(self, data, files, name):
        if name in data:
            try:
                return self.decompress(json.loads(data[name]))
            except (ValueError, TypeError, AttributeError):
                return [data[name]]
        return super().value_from_datadict(data, files, name)


class SettingsField(forms.MultiValueField):
    def __init__(self, fields, **kwargs):
        self.names = list(fields)
        super().__init__(fields=list(fields.values()), widget=SettingsWidget(fields), require_all_fields=False, **kwargs)

    def compress(self, values):
        return {key: value for key, value in zip(self.names, values) if value not in (None, "", [], "inherit")}


def choices(values):
    return [(v, v.replace("_", " ").capitalize()) for v in values]


def configure_fields(form):
    """Apply to edit/bulk forms without changing their existing fieldsets."""
    from netbox.forms import PrimaryModelForm
    if isinstance(form, PrimaryModelForm) and getattr(form, "fieldsets", None):
        # NetBox's native edit template renders these fields after all fieldsets.
        fieldsets = []
        for original in form.fieldsets:
            fieldset = copy.copy(original)
            fieldset.items = tuple(item for item in fieldset.items if item not in ("owner", "owner_group", "comments"))
            if fieldset.items:
                fieldsets.append(fieldset)
        form.fieldsets = tuple(fieldsets)
    from .services.monitoring_settings import CHECKS
    from .operational_choices import FindingSeverityChoices, FindingStatusChoices
    from .labels import display_label
    for name, original in list(form.fields.items()):
        is_lines = type(original).__name__ == "LineListField"
        if not isinstance(original, forms.JSONField) and not is_lines:
            continue
        options = dict(required=original.required, label=original.label, initial=original.initial)
        replacement = None
        if name in {"monitoring_overrides", "notification_overrides"}:
            fields = {key: forms.ChoiceField(required=False, choices=[("inherit", "Use global default"), ("enabled", "Enabled"), ("disabled", "Disabled")]) for key in sorted(CHECKS)}
            replacement = SettingsField(fields, **options)
        elif name == "network_policy":
            fields = {"enabled": forms.TypedChoiceField(required=False, choices=[("", "Enabled (default)"), ("true", "Enabled"), ("false", "Disabled")], coerce=lambda v: str(v).lower() == "true", empty_value=None)}
            for key in ("allowed_hosts", "denied_hosts", "allowed_cidrs", "denied_cidrs"):
                fields[key] = EntriesField(required=False)
            fields["allowed_ports"] = EntriesField(required=False, item_field=forms.IntegerField(min_value=1, max_value=65535))
            fields["allowed_schemes"] = forms.MultipleChoiceField(required=False, choices=[("http", "HTTP"), ("https", "HTTPS")])
            replacement = SettingsField(fields, **options)
        elif name == "defaults":
            from .forms import CSRGenerateForm
            from .services.csr_templates import ALLOWED
            fields = {key: copy.deepcopy(CSRGenerateForm.base_fields[key]) for key in CSRGenerateForm.base_fields if key in ALLOWED}
            for key, field in list(fields.items()):
                field.required = False
                field.widget.is_required = False
                if key == "sans":
                    fields[key] = SANField(required=False, label="Subject alternative names (SANs)")
                elif isinstance(field, forms.BooleanField):
                    fields[key] = forms.TypedChoiceField(required=False, label=field.label, choices=[("", "Use global default"), ("true", "Yes"), ("false", "No")], coerce=lambda v: str(v).lower() == "true", empty_value=None)
                elif isinstance(field, forms.ChoiceField):
                    field.choices = [("", "Use global default"), *field.choices]
            replacement = SettingsField(fields, **options)
        elif name in {"severities", "statuses", "categories", "object_types", "finding_codes", "tag_names", "owner_ids"}:
            if name == "severities":
                values = list(FindingSeverityChoices)
            elif name == "statuses":
                values = list(FindingStatusChoices)
            elif name == "object_types":
                values = [("netbox_certificates." + key, label) for key, label in (("certificate", "Certificate"), ("privatekey", "Private key"), ("csr", "CSR"), ("bundle", "Bundle"), ("service", "Service"))]
            elif name == "tag_names":
                from extras.models import Tag
                values = [(v, v) for v in Tag.objects.values_list("name", flat=True)]
            elif name == "owner_ids":
                from users.models import Owner
                values = list(Owner.objects.values_list("pk", "name"))
            elif name == "categories":
                from .finding_catalog import FINDING_CATEGORIES
                values = choices(FINDING_CATEGORIES)
            else:
                from .finding_catalog import FINDING_CODES
                values = [(v, display_label(v.replace("_", " ").capitalize())) for v in FINDING_CODES]
            # Preserve previously stored scopes even if an object/type was retired.
            initial = form.initial.get(name, original.initial) or []
            known = {str(key) for key, label in values}
            values.extend((v, str(v)) for v in initial if str(v) not in known)
            replacement = forms.TypedMultipleChoiceField(choices=values, coerce=int if name == "owner_ids" else str, empty_value=None if "BulkEdit" in type(form).__name__ else [], **options)
        elif name == "webhook_headers":
            preserve = type(form).__name__ == "AlertSettingsForm"
            replacement = EntriesField(pairs=True, preserve_blank=preserve, help_text="Leave blank to keep saved headers; use Clear saved webhook headers to remove them." if preserve else "Add a name and value for each HTTP header.", **options)
        elif name in {"recipients", "additional_urls", "crl_urls", "ocsp_urls", "subject_alternative_names"}:
            replacement = EntriesField(item_field=forms.EmailField() if name == "recipients" else forms.URLField() if name.endswith("urls") else forms.CharField(), legacy_lines=is_lines, preserve_blank="BulkEdit" in type(form).__name__, **options)
        if replacement is not None:
            replacement.label = display_label(original.label or name.replace("_", " ").capitalize())
            form.fields[name] = replacement
