from django.core.exceptions import PermissionDenied

PLUGIN_PERMISSION = "netbox_certificates.view_plugin_certificate"
IMPORT_PERMISSIONS = {
    "certificate": "netbox_certificates.add_certificate",
    "csr": "netbox_certificates.add_csr",
    "private_key": "netbox_certificates.add_privatekey",
}
STANDARD_ACTIONS = {"view", "add", "change", "delete"}


def can_access_plugin(user):
    return bool(user and user.is_authenticated and user.is_active and user.has_perm(PLUGIN_PERMISSION))


def require_bundle_download(user, bundle, chain):
    members = [bundle.certificate, bundle.csr, *chain]
    if any(member and not object_allowed(user, member, "download") for member in members):
        raise PermissionDenied("Download permission is required for every exported certificate and CSR.")
    if bundle.private_key_id and not object_allowed(user, bundle.private_key, "download"):
        raise PermissionDenied("Download permission is required for each private key in the export.")


def require_action_permission(model, user, action):
    if not can_access_plugin(user) or not user.has_perm(permission_name(model, action)):
        raise PermissionDenied("You do not have permission for this operation.")


def permission_name(model, action):
    return f"{model._meta.app_label}.{action}_{model._meta.model_name}"


def action_queryset(model, user, action="view"):
    qs = model.objects.all()
    if not can_access_plugin(user):
        return qs.none()
    if getattr(user, "is_superuser", False):
        return qs
    if not user.has_perm(permission_name(model, action)):
        return qs.none()
    if hasattr(qs, "restrict"):
        qs = qs.restrict(user, action)
        return qs.restrict(user, "view") if action not in STANDARD_ACTIONS else qs
    return qs


def object_allowed(user, obj, action="view"):
    if obj is None or not can_access_plugin(user):
        return False
    if getattr(user, "is_superuser", False):
        return True
    model = obj.__class__
    if not user.has_perm(permission_name(model, action)):
        return False
    manager = getattr(model, "objects", None)
    if manager is not None and hasattr(manager, "restrict"):
        return action_queryset(model, user, action).filter(pk=obj.pk).exists()
    return True
