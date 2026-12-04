"""Permission-scoped operational history and categorized administrative settings."""
from django import forms
from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.shortcuts import render, redirect
from django.views import View
from .models import Certificate, PrivateKey, Service
from .models_v1 import AlertSettings
from .activity import ServiceCheckRecord, PrivateKeyAccessRecord, RevocationCheckRecord
from .permissions import action_queryset

CATEGORIES = {
    "general": ("General", ("import_chain_default", "preserve_archive_default", "vault_findings_per_page", "vault_expiration_limit", "vault_show_expiration", "vault_show_assignments", "vault_show_evidence")),
    "certificates": ("Certificates", ("expiration_warning_days",)),
    "security": ("Cryptography & Security", ("minimum_rsa_bits",)),
    "csr": ("CSR Generation", ("csr_rsa_bits",)),
    "services": ("Service Monitoring", ("service_checks_enabled",)),
    "revocation": ("Revocation Monitoring", ("revocation_interval_hours", "revocation_scope")),
    "health": ("Health & Compliance", ("monitoring_defaults", "require_san", "allow_wildcards", "forbid_key_reuse", "max_validity_days")),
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
        if request.method == "POST" and form.is_valid():
            form.save()
            from .services.events import emit
            # Settings are private; use the configured public rule for safe native events where available.
            if instance.rule_id:
                emit("settings_changed",instance.rule,user=request.user)
            messages.success(request, "Settings saved.")
            return redirect("plugins:netbox_certificate_manager:settings_category", category=category)
        return render(request, "netbox_certificate_manager/settings_category.html", {"form": form, "title":title, "categories": CATEGORIES, "category":category})


class HistoryView(LoginRequiredMixin, View):
    def get(self, request, kind):
        kinds = {
            "service": (ServiceCheckRecord, Service, "service_id", ("created","service_name","url","result","duration_ms")),
            "revocation": (RevocationCheckRecord, Certificate, "certificate_id", ("created","certificate_name","method","result","reason")),
            "key": (PrivateKeyAccessRecord, PrivateKey, "key_id", ("created","key_name","actor","operation","result")),
        }
        if kind not in kinds:
            raise PermissionDenied
        model, target, key, fields = kinds[kind]
        visible = action_queryset(target, request.user)
        records = model.objects.all()
        if not request.user.is_superuser:
            records = records.filter(**{key+"__in": visible.values("pk")})
        if request.GET.get("object_id", "").isdigit():
            records = records.filter(**{key: int(request.GET["object_id"])})
        if request.GET.get("result"):
            records = records.filter(result=request.GET["result"])
        page = Paginator(records, 50).get_page(request.GET.get("page"))
        rows = [[getattr(record, field) for field in fields] for record in page]
        return render(request,"netbox_certificate_manager/history.html",{"title":{"service":"Service Checks","revocation":"Revocation Checks","key":"Private Key Access"}[kind],"fields":fields,"rows":rows,"page":page})


class CheckRevocationView(LoginRequiredMixin, View):
    def post(self, request, pk):
        from django.shortcuts import get_object_or_404
        from .services.revocation import check
        certificate = get_object_or_404(action_queryset(Certificate,request.user,"check_revocation"),pk=pk)
        results = check(certificate,actor=request.user.get_username())
        messages.info(request, "; ".join(f"{v['method'].upper()}: {v['result']}" for v in results))
        return redirect(certificate.get_absolute_url())
