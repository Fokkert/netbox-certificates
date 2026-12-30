from netbox.context import current_request
from netbox.plugins import PluginMenu, PluginMenuItem

from .permissions import IMPORT_PERMISSIONS, PLUGIN_PERMISSION


def item(route, title, permission=None, *, staff_only=False):
    permissions = [PLUGIN_PERMISSION]
    if permission:
        permissions.append(f"netbox_certificates.{permission}")
    return PluginMenuItem(
        link=f"plugins:netbox_certificates:{route}", link_text=title,
        permissions=permissions, staff_only=staff_only, auth_required=True,
    )


class ImportMenuItem(PluginMenuItem):
    """NetBox requires all listed actions, but any supported import type is sufficient."""

    @property
    def permissions(self):
        request = current_request.get()
        for permission in IMPORT_PERMISSIONS.values():
            if request and request.user.has_perm(permission):
                return [PLUGIN_PERMISSION, permission]
        return self._permissions

    @permissions.setter
    def permissions(self, value):
        self._permissions = value


menu = PluginMenu(label="SSL Certificates", icon_class="mdi mdi-certificate-outline", groups=(
    ("General", (
        item("dashboard", "Overview"),
        ImportMenuItem(
            link="plugins:netbox_certificates:import_objects", link_text="Import Objects",
            auth_required=True, permissions=[PLUGIN_PERMISSION, IMPORT_PERMISSIONS["certificate"]],
        ),
        item("csr_generate", "Generate CSR", "add_csr"),
    )),
    ("Inventory", tuple(item(f"{model}_list", title, f"view_{model}") for model, title in (
        ("certificate", "Certificates"), ("certificateauthority", "Certificate Authorities"),
        ("certificatetemplate", "Certificate Templates"), ("csr", "CSRs"),
        ("privatekey", "Private Keys"), ("bundle", "Bundles"),
        ("artifactgroup", "Groups"), ("service", "Services"),
    ))),
    ("Administration", (
        item("alertrule_list", "Alert Rules", "view_alertrule"),
        item("alertchannel_list", "Alert Channels", "view_alertchannel"),
        item("logs", "Logs"),
        item("settings", "Settings", staff_only=True),
    )),
))
