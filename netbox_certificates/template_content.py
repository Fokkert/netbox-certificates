from django.contrib.contenttypes.models import ContentType
from django.templatetags.static import static
from django.urls import reverse
from django.utils.html import format_html
from netbox.plugins import PluginTemplateExtension

from . import config

from .operational_models import ObjectLink
from .permissions import can_access_plugin, action_queryset, object_allowed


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
        if request is None or not can_access_plugin(request.user):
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
        if request is None or not can_access_plugin(request.user):
            return ""
        if not request.user.has_perm("netbox_certificates.view_objectlink"):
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
        if not match or not can_access_plugin(self.context["request"].user):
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


class ObjectActions(PluginTemplateExtension):
    models = [f"netbox_certificates.{name}" for name in (
        "certificate", "csr", "privatekey", "bundle", "service", "artifactgroup", "alertchannel", "alertrule"
    )]

    def buttons(self):
        obj = self.context["object"]
        user = self.context["request"].user
        if not can_access_plugin(user):
            return ""
        kind = obj._meta.model_name
        context = {"kind": kind}
        if kind in ("alertchannel", "alertrule"):
            if object_allowed(user, obj, "test"):
                context["test_url"] = reverse(f"plugins:netbox_certificates:{kind}_test", args=[obj.pk])
        else:
            if user.has_perm("netbox_certificates.add_objectlink"):
                context["link_type"] = ContentType.objects.get_for_model(obj).pk
            if kind == "bundle" and (not obj.private_key_id or object_allowed(user, obj.private_key, "download")):
                context["export"] = object_allowed(user, obj, "export")
            if kind in ("certificate", "csr", "privatekey"):
                context["download"] = object_allowed(user, obj, "download")
            if kind == "certificate" and object_allowed(user, obj, "check_revocation"):
                from .services.monitoring_settings import enabled
                context["revocation"] = any(enabled(obj, method) for method in ("crl", "ocsp"))
        return self.render("netbox_certificates/inc/object_actions.html", extra_context=context)


template_extensions = [ObjectLinksExtension, CertificatesHead, ObjectActions]
