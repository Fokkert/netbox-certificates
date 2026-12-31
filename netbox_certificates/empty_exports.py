"""Consistent no-data responses for UI and API exports."""
from django.http import JsonResponse
from django.shortcuts import render


def empty_export_response(request):
    warning = "There are no objects available to export with the current filters and permissions."
    if hasattr(request, "accepted_renderer"):
        return JsonResponse({"warning": warning, "count": 0})
    return render(request, "netbox_certificates/empty_export.html", {"warning": warning})


class EmptyListExportMixin:
    def _export_fields(self):
        # Never send a model instance, foreign key, tag list or internal state
        # to NetBox's table and template exporters.
        from .services.portable import FIELDS
        allowed = {
            **FIELDS,
            "certificate": ("name", "status", "valid_from", "valid_to", "is_ca", "alert_trigger", "trigger_unit"),
            "privatekey": ("name", "status", "key_type", "key_size"),
            "csr": ("name", "key_type", "key_size"),
            "bundle": ("name", "status"),
            "certificateauthority": ("name", "authority_type", "status", "organization"),
            "certificatetemplate": ("name",),
        }
        model = self.queryset.model
        return [field.name for field in model._meta.concrete_fields
                if field.name in allowed[model._meta.model_name] and not field.is_relation]

    def export_table(self, table, columns=None, **kwargs):
        allowed = self._export_fields()
        fields = [name for name in (columns or allowed) if name in allowed]
        if not fields:
            return JsonResponse({"detail": "Select an object property to export."}, status=400)
        return super().export_table(table, columns=fields, **kwargs)

    def export_template(self, template, request):
        self.queryset = self.queryset.values(*self._export_fields())
        return super().export_template(template, request)

    def export_yaml(self):
        import yaml
        return yaml.safe_dump_all(self.queryset.values(*self._export_fields()).iterator())


    def get(self, request, *args, **kwargs):
        if "export" in request.GET or "_export" in request.GET:
            queryset = self.queryset.restrict(request.user, "view")
            if self.filterset:
                filters = self.filterset(request.GET, queryset=queryset, request=request)
                if filters.is_valid():
                    queryset = filters.qs
                else:
                    return super().get(request, *args, **kwargs)
            if not queryset.exists():
                return empty_export_response(request)
        return super().get(request, *args, **kwargs)
