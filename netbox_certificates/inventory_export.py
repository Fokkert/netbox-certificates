"""One bounded-memory archive for selected cryptographic and metadata types."""

import json
import tempfile
import zipfile

from django import forms
from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.exceptions import PermissionDenied
from django.core.serializers.json import DjangoJSONEncoder
from django.shortcuts import render
from django.views import View
from .preview import export_preview, preview_requested

from .bulk_export import EXPORT_CONFIG, _bundle_members, _material_for_object, _secure_file_response, _write_member
from .empty_exports import empty_export_response
from .metadata_export import CONFIG, serialize_object
from .permissions import action_queryset, permission_name, require_action_permission


TYPE_LABELS = {
    "certificate": "Certificates (including CAs)", "privatekey": "Private keys", "csr": "CSRs", "bundle": "Bundles",
    "artifactgroup": "Groups", "service": "Services", "objectlink": "Object links", "healthfinding": "Health findings",
    "alertrule": "Alert rules", "alertchannel": "Alert channels", "alertevent": "Alert history",
}


def export_permission(kind):
    if kind in EXPORT_CONFIG:
        return EXPORT_CONFIG[kind]["model"], EXPORT_CONFIG[kind]["action"]
    model, _, action, _ = CONFIG[kind]
    return model, action


def export_choices(user):
    choices = []
    for kind, label in TYPE_LABELS.items():
        model, action = export_permission(kind)
        if user.has_perm(permission_name(model, "view")) and user.has_perm(permission_name(model, action)):
            choices.append((kind, label))
    return choices


class InventoryExportForm(forms.Form):
    def __init__(self, user, *args, **kwargs):
        super().__init__(*args, **kwargs)
        choices = export_choices(user)
        if not choices:
            raise PermissionDenied
        self.fields["types"].choices = choices

    types = forms.MultipleChoiceField(choices=list(TYPE_LABELS.items()),
                                     widget=forms.CheckboxSelectMultiple(attrs={"class": "form-check-input"}),
                                     initial=["certificate", "privatekey", "csr", "bundle"], label="Object types")


def export_inventory(request, selected):
    querysets = {}
    for kind in selected:
        model, action = export_permission(kind)
        require_action_permission(model, request.user, action)
        queryset = action_queryset(model, request.user, action)
        if kind == "bundle":
            queryset = queryset.select_related("certificate", "private_key", "csr").prefetch_related("chain_certificates")
        querysets[kind] = queryset.order_by("pk")
    if not any(queryset.exists() for queryset in querysets.values()):
        return empty_export_response(request)
    output = tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024, mode="w+b")
    preview = preview_requested(request)
    counts, size = {}, 0
    try:
        with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as archive:
            for kind, queryset in querysets.items():
                counts[TYPE_LABELS[kind]] = 0
                for index, obj in enumerate(queryset.iterator(chunk_size=200), 1):
                    counts[TYPE_LABELS[kind]] += 1
                    if kind == "bundle":
                        members = _bundle_members(obj, user=request.user, directory=f"bundles/bundle-{index}", include_chain=True)
                    elif kind in EXPORT_CONFIG:
                        name, data = _material_for_object(kind, obj)
                        members = [(f"{kind}/{name}", data, obj)]
                    else:
                        data = json.dumps(serialize_object(obj), cls=DjangoJSONEncoder, ensure_ascii=False).encode("utf-8")
                        members = [(f"objects/{kind}/{index}.json", data, obj)]
                    for filename, data, _ in members:
                        size += len(data)
                        if not preview:
                            _write_member(archive, filename, data)
        if preview:
            output.close()
            return export_preview(request, counts, size)
        return _secure_file_response(output, "certificate-inventory.zip")
    except Exception:
        output.close()
        raise


class InventoryExportView(LoginRequiredMixin, View):
    def get(self, request):
        return render(request, "netbox_certificates/inventory_export.html", {"form": InventoryExportForm(request.user)})

    def post(self, request):
        form = InventoryExportForm(request.user, request.POST)
        if form.is_valid():
            from .services.encryption import PrivateKeyEncryptionError
            from .services.pkcs12_export import PFXExportError
            try:
                return export_inventory(request, form.cleaned_data["types"])
            except PFXExportError as exc:
                form.add_error(None, str(exc))
            except PrivateKeyEncryptionError:
                form.add_error(None, "Stored private-key material could not be decrypted. No archive was returned.")
        return render(request, "netbox_certificates/inventory_export.html", {"form": form})
