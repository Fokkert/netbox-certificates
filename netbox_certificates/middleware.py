"""Collect key reads inside requests and persist after view transactions finish."""
from contextvars import ContextVar

from django.core.exceptions import PermissionDenied

from .permissions import can_access_plugin
from .activity import PrivateKeyAccessRecord


_access_context = ContextVar("ncm_key_access", default=None)


def sanitize_event_requests():
    """Prevent native Event Rules from persisting import forms in RQ jobs."""
    from netbox.context import events_queue
    for event in events_queue.get().values():
        object_type = event.get("object_type")
        if object_type is not None and object_type.app_label == "netbox_certificates":
            event.pop("request", None)


def record_key_access(key, result):
    context = _access_context.get()
    if key is None:
        return
    if context is None:
        PrivateKeyAccessRecord.objects.create(key_id=key.pk, key_name=key.name[:160], actor="system",
            operation="material_use", result=result, response_status=200 if result == "success" else 500)
        from .services.events import emit
        emit("material_accessed", key, outcome=result)
        return
    request, records = context
    user = getattr(request, "user", None)
    if not user or not user.is_authenticated:
        return
    operation = "csr_signing" if "generate-csr" in request.path or "generate" in request.path else "material_export"
    # One record per key/result per request, including multi-format exports.
    records[(key.pk, result)] = {
        "key_id": key.pk, "key_name": key.name[:160], "actor": user.get_username()[:150],
        "operation": operation, "result": result,
    }


class KeyAccessAuditMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def process_view(self, request, view_func, view_args, view_kwargs):
        # DRF authenticates API tokens later, in the API view.
        if "netbox_certificates" in request.resolver_match.namespaces and not can_access_plugin(request.user):
            raise PermissionDenied

    def __call__(self, request):
        records = {}
        token = _access_context.set((request, records))
        status = 500
        try:
            response = self.get_response(request)
            status = response.status_code
            return response
        finally:
            _access_context.reset(token)
            sanitize_event_requests()
            match = getattr(request, "resolver_match", None)
            user = getattr(request, "user", None)
            if status in (403, 404) and match and getattr(user, "is_authenticated", False):
                name = match.url_name or ""
                sensitive = any(word in name for word in ("download", "export", "generate", "reveal"))
                if sensitive and any(ns in {"netbox_certificates", "netbox_certificates-api"} for ns in match.namespaces):
                    key_id = match.kwargs.get("pk", 0) if match.kwargs.get("kind") == "privatekey" else 0
                    records[(key_id, "denied")] = {
                        "key_id": key_id, "key_name": "Restricted sensitive operation",
                        "actor": user.get_username()[:150], "operation": name[:32], "result": "denied",
                    }
            # Fail closed if persistence fails: do not silently serve unaudited keys.
            if records:
                PrivateKeyAccessRecord.objects.bulk_create([
                    PrivateKeyAccessRecord(**values, response_status=status) for values in records.values()
                ])
                from .models import PrivateKey
                from .services.events import emit
                keys = PrivateKey.objects.in_bulk({values["key_id"] for values in records.values()})
                for values in records.values():
                    key = keys.get(values["key_id"])
                    if key is not None:
                        emit("material_accessed", key, user=user, outcome=values["result"])
