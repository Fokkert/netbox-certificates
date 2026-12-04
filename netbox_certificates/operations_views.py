"""Permission-scoped operational history and categorized administrative settings."""
from django import forms
from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.shortcuts import render, redirect
from django.views import View
from .models import Certificate, PrivateKey, Service
from .operational_models import AlertSettings
from .activity import ServiceCheckRecord, PrivateKeyAccessRecord, RevocationCheckRecord, SettingsAuditRecord
from .permissions import action_queryset

CATEGORIES = {
    "general": ("General", ("import_chain_default", "preserve_archive_default", "vault_findings_per_page", "vault_expiration_limit", "vault_show_expiration", "vault_show_assignments", "vault_show_evidence")),
    "certificates": ("Certificates", ("expiration_warning_days",)),
    "security": ("Cryptography & Security", ("minimum_rsa_bits", "network_policy")),
    "csr": ("CSR Generation", ("csr_rsa_bits",)),
    "services": ("Service Monitoring", ("service_checks_enabled",)),
    "revocation": ("Revocation Monitoring", ("revocation_enabled", "revocation_interval_hours", "revocation_scope", "revocation_strategy")),
    "health": ("Health & Compliance", ("monitoring_enabled", "require_san", "allow_wildcards", "forbid_key_reuse", "max_validity_days")),
    "notifications": ("Alerts & Notifications", ("notifications_enabled",)),
    "retention": ("Audit & Retention", ("service_retention_days", "revocation_retention_days")),
    "background": ("Background Processing", ("health_scan_enabled", "health_scan_interval_minutes", "alert_interval_minutes")),
}


class SettingsView(LoginRequiredMixin, View):
    def get(self, request, category="general"):
        return self.page(request, category)

    def post(self, request, category="general"):
        return self.page(request, category)

    def page(self, request, category):
        if not request.user.is_superuser:
            raise PermissionDenied
        if category not in CATEGORIES:
            raise PermissionDenied
        title, fields = CATEGORIES[category]
        instance = AlertSettings.objects.filter(pk=1).first() or AlertSettings()
        Form = forms.modelform_factory(AlertSettings, fields=fields)
        form = Form(request.POST if request.method == "POST" else None, instance=instance)
        from .structured_forms import configure_fields
        from .labels import display_label
        configure_fields(form)
        for name, field in form.fields.items():
            field.label = display_label(field.label or name.replace("_", " ").capitalize())
        from .services.monitoring_settings import CHECKS
        checks = ("crl", "ocsp") if category == "revocation" else sorted(CHECKS - {"crl", "ocsp"}) if category == "health" else ()
        for check in checks:
            for prefix, label in (("", "Monitor"), ("notify_", "Send alerts for")):
                name = prefix + check
                form.fields[name] = forms.BooleanField(required=False,
                    initial=instance.monitoring_defaults.get(name, check not in {"crl", "ocsp"}),
                    label=label + " " + (check.upper() if check in {"crl", "ocsp"} else check.replace("_", " ")) + " by default")
        if request.method == "POST" and form.is_valid():
            if checks:
                instance.monitoring_defaults = {**instance.monitoring_defaults,
                    **{prefix+check:form.cleaned_data[prefix+check] for check in checks for prefix in ("", "notify_")}}
            form.save()
            messages.success(request, "Settings saved.")
            return redirect("plugins:netbox_certificates:settings_category", category=category)
        return render(request, "netbox_certificates/settings_category.html", {"form": form, "title":title, "categories": CATEGORIES, "category":category})


class HistoryView(LoginRequiredMixin, View):
    def get(self, request, kind):
        kinds = {
            "settings": (SettingsAuditRecord, None, None, ("created","actor","changed_fields","result")),
            "service": (ServiceCheckRecord, Service, "service_id", ("created","service_name","url","result","duration_ms")),
            "revocation": (RevocationCheckRecord, Certificate, "certificate_id", ("created","certificate_name","method","result","reason")),
            "key": (PrivateKeyAccessRecord, PrivateKey, "key_id", ("created","key_name","actor","operation","result")),
        }
        if kind not in kinds:
            raise PermissionDenied
        model, target, key, fields = kinds[kind]
        if target is None and not request.user.is_superuser:
            raise PermissionDenied
        visible = action_queryset(target, request.user) if target is not None else None
        records = model.objects.all()
        if not request.user.is_superuser:
            records = records.filter(**{key+"__in": visible.values("pk")})
        if key and request.GET.get("object_id", "").isdigit():
            records = records.filter(**{key: int(request.GET["object_id"])})
        if request.GET.get("result"):
            records = records.filter(result=request.GET["result"])
        page = Paginator(records, 50).get_page(request.GET.get("page"))
        from .history_tables import HISTORY_TABLES
        from utilities.paginator import EnhancedPaginator
        table = HISTORY_TABLES[kind](records)
        table.configure(request)
        table.paginate(per_page=50, page=page.number, paginator_class=EnhancedPaginator)
        rows = [[getattr(record, field) for field in fields] for record in page]
        return render(request,"netbox_certificates/history.html",{"title":{"settings":"Settings Audit","service":"Service Checks","revocation":"Revocation Checks","key":"Private Key Access"}[kind],"fields":fields,"rows":rows,"page":page,"table":table})


class CheckRevocationView(LoginRequiredMixin, View):
    def post(self, request, pk):
        from django.shortcuts import get_object_or_404
        from .services.revocation import check
        certificate = get_object_or_404(action_queryset(Certificate,request.user,"check_revocation").filter(pk__in=action_queryset(Certificate,request.user).values("pk")),pk=pk)
        results = check(certificate,actor=request.user.get_username())
        messages.info(request, "; ".join(f"{v['method'].upper()}: {v['result']}" for v in results))
        return redirect(certificate.get_absolute_url())
