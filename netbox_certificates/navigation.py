from netbox.plugins import PluginMenu, PluginMenuItem


def item(route, title, model=None):
    return PluginMenuItem(link="plugins:netbox_certificates:"+route, link_text=title,
        permissions=["netbox_certificates.view_"+model] if model else [])

menu = PluginMenu(label="SSL Certificates", icon_class="mdi mdi-certificate-outline", groups=(
    ("General", (item("dashboard", "Overview"), item("import_objects", "Import Objects"), item("csr_generate", "Generate CSR", "csr"))),
    ("Inventory", tuple(item(route, title, model) for route,title,model in (
        ("certificate_list","Certificates","certificate"), ("certificateauthority_list","Certificate Authorities","certificateauthority"),
        ("privatekey_list","Private Keys","privatekey"), ("csr_list","CSRs","csr"),
        ("certificatetemplate_list","Certificate Templates","certificatetemplate"), ("bundle_list","Bundles","bundle"),
        ("artifactgroup_list","Groups","artifactgroup"), ("service_list","Services","service")))),
    ("Activity", (item("service_history","Service Checks","service"), item("revocation_history","Revocation Checks","certificate"), item("alertevent_list","Alert History","alertevent"), item("key_history","Private Key Access","privatekey"))),
    ("Administration", (item("alertrule_list","Alert Rules","alertrule"),item("alertchannel_list","Alert Channels","alertchannel"),item("settings","Settings"))),
))
