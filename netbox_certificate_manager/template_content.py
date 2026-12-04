from django.contrib.contenttypes.models import ContentType
from netbox.plugins import PluginTemplateExtension

from .operational_models import ObjectLink
from .permissions import action_queryset, object_allowed


PLUGIN_RELATIONSHIP_MODELS = [
    "netbox_certificate_manager.artifactgroup",
    "netbox_certificate_manager.service",
    "netbox_certificate_manager.bundle",
    "netbox_certificate_manager.certificate",
    "netbox_certificate_manager.privatekey",
    "netbox_certificate_manager.csr",
    "netbox_certificate_manager.healthfinding",
    "netbox_certificate_manager.alertrule",
    "netbox_certificate_manager.alertchannel",
    "netbox_certificate_manager.alertevent",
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
        "netbox_certificate_manager.artifactgroup",
        "netbox_certificate_manager.bundle",
        "netbox_certificate_manager.certificate",
        "netbox_certificate_manager.privatekey",
        "netbox_certificate_manager.csr",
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
            "netbox_certificate_manager/inc/service_assignments.html",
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
            "netbox_certificate_manager/inc/object_links.html",
            extra_context={
                "object_links": [link for link in links if object_allowed(request.user, link.target)],
                "reverse_object_links": [link for link in reverse_links if object_allowed(request.user, link.source)],
                "source_content_type": content_type,
            },
        )


template_extensions = [ObjectLinksExtension]
