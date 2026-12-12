from django.contrib.contenttypes.models import ContentType
from django.templatetags.static import static
from django.urls import reverse
from django.utils.html import format_html
from netbox.plugins import PluginTemplateExtension

from . import config

from .operational_models import ObjectLink
from .permissions import action_queryset, object_allowed


PLUGIN_RELATIONSHIP_MODELS = [
    "netbox_certificates.artifactgroup",
    "netbox_certificates.service",
    "netbox_certificates.bundle",
    "netbox_certificates.certificate",
    "netbox_certificates.privatekey",
    "netbox_certificates.csr",
    "netbox_certificates.healthfinding",
    "netbox_certificates.alertrule",
    "netbox_certificates.alertchannel",
    "netbox_certificates.alertevent",
]

# Reciprocal ObjectLink visibility on common native NetBox inventory objects.
# Unknown/uninstalled models are harmless because template extensions are
# resolved only for models which exist in the running NetBox installation.
NATIVE_LINK_MODELS = [
    "dcim.site",
    "dcim.location",
    "dcim.rack",
    "dcim.device",
    "dcim.interface",
    "dcim.virtualdevicecontext",
    "ipam.ipaddress",
    "ipam.prefix",
    "ipam.aggregate",
    "ipam.vlan",
    "ipam.vrf",
    "virtualization.virtualmachine",
    "virtualization.vminterface",
    "virtualization.cluster",
    "circuits.circuit",
    "circuits.circuittermination",
    "tenancy.tenant",
    "vpn.tunnel",
    "wireless.wirelesslan",
]


class ServiceAssignmentsExtension(PluginTemplateExtension):
    models = [
        "netbox_certificates.artifactgroup",
        "netbox_certificates.bundle",
        "netbox_certificates.certificate",
        "netbox_certificates.privatekey",
        "netbox_certificates.csr",
    ]

    def right_page(self):
        obj = self.context.get("object")
        services = getattr(obj, "services", None)
        if services is None:
            return ""
        request = self.context.get("request")
        if request is None:
            return ""
        return self.render(
            "netbox_certificates/inc/service_assignments.html",
            extra_context={"linked_services": services.restrict(request.user, "view").order_by("name")},
        )


class ObjectLinksExtension(PluginTemplateExtension):
    models = [name for name in PLUGIN_RELATIONSHIP_MODELS if name.rsplit(".",1)[1] not in {
        "artifactgroup", "service", "bundle", "certificate", "privatekey", "csr"}] + NATIVE_LINK_MODELS

    def right_page(self):
        obj = self.context.get("object")
        if obj is None or not getattr(obj, "pk", None):
            return ""
        request = self.context.get("request")
        if request is None:
            return ""
        content_type = ContentType.objects.get_for_model(obj, for_concrete_model=False)
        links = action_queryset(ObjectLink, request.user, "view").filter(
            source_type=content_type,
            source_object_id=obj.pk,
            enabled=True,
        ).select_related("target_type")
        reverse_links = action_queryset(ObjectLink, request.user, "view").filter(
            target_type=content_type,
            target_object_id=obj.pk,
            enabled=True,
        ).select_related("source_type")
        return self.render(
            "netbox_certificates/inc/object_links.html",
            extra_context={
                "object_links": [link for link in links if object_allowed(request.user, link.target)],
                "reverse_object_links": [link for link in reverse_links if object_allowed(request.user, link.source)],
                "source_content_type": content_type,
            },
        )


class CertificatesHead(PluginTemplateExtension):
    def head(self):
        match = self.context["request"].resolver_match
        if not match:
            return ""
        if match.view_name == "core:plugin" and match.kwargs.get("name") == config.name:
            # NetBox 4.7 copies only the author and summary for local packages.
            return format_html(
                '<script src="{}" data-homepage="{}" data-license="{}" data-description="{}" defer></script>',
                static("netbox_certificates/plugin_details.js"), config.homepage_url,
                config.license_type, config.description_short,
            )
        if config.name in match.namespaces:
            return format_html('<link rel="stylesheet" href="{}">', static("netbox_certificates/pages.css"))
        return ""


class MaterialActions(PluginTemplateExtension):
    models = [f"netbox_certificates.{name}" for name in ("certificate", "csr", "privatekey", "bundle")]

    def buttons(self):
        obj = self.context["object"]
        user = self.context["request"].user
        kind = obj._meta.model_name
        if kind == "bundle":
            if not (object_allowed(user, obj, "export") or object_allowed(user, obj, "export_pfx")):
                return ""
            url = reverse("plugins:netbox_certificates:bundle_export", kwargs={"pk": obj.pk})
            label = "Export Bundle"
        else:
            if kind == "privatekey" and not user.is_superuser:
                return ""
            if not object_allowed(user, obj, "download"):
                return ""
            url = reverse("plugins:netbox_certificates:download", kwargs={"kind": kind, "pk": obj.pk})
            label = "Download"
        return format_html(
            '<a class="btn btn-primary" href="{}"><i class="mdi mdi-download" aria-hidden="true"></i> {}</a>',
            url, label,
        )


template_extensions = [ObjectLinksExtension, CertificatesHead, MaterialActions]
