"""Render only counts from the validation path, never uploaded or decrypted data."""
from django.shortcuts import render


def _preview(request, title, counts, size=None, filtered=False):
    params = request.GET.copy()
    params["download"] = "1"
    response = render(request, "netbox_certificates/preview.html", {
        "title": title, "counts": counts, "size": size,
        "proceed": "Proceed with import" if size is None else "Proceed with export",
        "download": "?" + params.urlencode() if filtered else None,
    })
    response["Cache-Control"] = "private, no-store"
    return response


def import_preview(request, counts):
    return _preview(request, "Import preview", counts)


def preview_requested(request):
    if hasattr(request, "query_params"):
        from rest_framework import serializers
        raw = request.query_params.get("preview", request.data.get("preview", False))
        return serializers.BooleanField().run_validation(raw)
    return request.POST.get("preview") == "1"


def export_preview(request, counts, size, filtered=False):
    if hasattr(request, "query_params"):
        from rest_framework.response import Response
        return Response({"counts": counts, "bytes": size})
    return _preview(request, "Export preview", counts, size, filtered)
