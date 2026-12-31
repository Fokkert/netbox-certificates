from .empty_exports import empty_export_response
import hashlib
import json
import tempfile
import zipfile

from django.core.serializers.json import DjangoJSONEncoder
from django.http import FileResponse, Http404, QueryDict, JsonResponse
from django.views import View
from django.contrib.auth.mixins import LoginRequiredMixin
from .services.portable import serialize_object

from .inventory_filtersets import ArtifactGroupV1FilterSet
from .operational_filtersets import (
    AlertChannelFilterSet,
    AlertEventFilterSet,
    AlertRuleFilterSet,
    HealthFindingFilterSet,
    ObjectLinkFilterSet,
    ServiceFilterSet,
)
from .models import ArtifactGroup
from .operational_models import AlertChannel, AlertEvent, AlertRule, HealthFinding, ObjectLink, Service
from .permissions import action_queryset, require_action_permission


CONFIG = {
    "artifactgroup": (ArtifactGroup, ArtifactGroupV1FilterSet, "archive_export", "groups-export.zip"),
    "service": (Service, ServiceFilterSet, "archive_export", "services-export.zip"),
    "healthfinding": (HealthFinding, HealthFindingFilterSet, "archive_export", "health-findings-export.zip"),
    "objectlink": (ObjectLink, ObjectLinkFilterSet, "archive_export", "object-links-export.zip"),
    "alertchannel": (AlertChannel, AlertChannelFilterSet, "archive_export", "alert-channels-export.zip"),
    "alertrule": (AlertRule, AlertRuleFilterSet, "archive_export", "alert-rules-export.zip"),
    "alertevent": (AlertEvent, AlertEventFilterSet, "archive_export", "alert-events-export.zip"),
}


def _filtered_data(filterset_class, request):
    allowed = set(filterset_class.base_filters.keys()) | {"filter", "filter_id"}
    data = QueryDict("", mutable=True)
    for key in allowed:
        for value in request.GET.getlist(key):
            data.appendlist(key, value)
    return data


def _write(archive, name, data):
    info = zipfile.ZipInfo(name)
    info.create_system = 3
    info.external_attr = 0o600 << 16
    archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED)
    return hashlib.sha256(data).hexdigest()


class MetadataArchiveExportView(LoginRequiredMixin, View):
    spool_limit = 8 * 1024 * 1024

    def get(self, request, kind):
        try:
            model, filterset_class, action, filename = CONFIG[kind]
        except KeyError:
            raise Http404("Unknown archive export type.")

        require_action_permission(model, request.user, action)
        queryset = action_queryset(model, request.user, action)
        filter_data = _filtered_data(filterset_class, request)
        filterset = filterset_class(filter_data, queryset=queryset, request=request)
        if not filterset.is_valid():
            return JsonResponse({"detail": "Invalid export filters.", "errors": filterset.errors.get_json_data()}, status=400)
        objects = list(filterset.qs.order_by("pk"))
        if not objects:
            return empty_export_response(request)
        records = [serialize_object(obj, request.user) for obj in objects]
        data = json.dumps(records, indent=2, sort_keys=True, cls=DjangoJSONEncoder).encode("utf-8")
        from .preview import export_preview, preview_requested
        if preview_requested(request) or (not hasattr(request, "query_params") and request.GET.get("download") != "1"):
            return export_preview(request, {kind: len(records)}, len(data), filtered=True)

        output = tempfile.SpooledTemporaryFile(max_size=self.spool_limit, mode="w+b")
        with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as archive:
            _write(archive, "objects.json", data)
        output.seek(0)
        response = FileResponse(output, as_attachment=True, filename=filename, content_type="application/zip")
        response["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
        response["Pragma"] = "no-cache"
        response["X-Content-Type-Options"] = "nosniff"
        return response
