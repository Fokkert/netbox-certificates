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

from .settings_catalog import CATEGORIES, DESCRIPTIONS, GROUPS, FIELD_TEXT, CHECK_TEXT, ICONS


def settings_cards(config):
    summaries = {
        "general": f"{config.csr_rsa_bits}-bit RSA",
        "health": f"{config.expiration_warning_days}-day warning" if config.monitoring_enabled else "Off",
        "revocation": config.get_revocation_strategy_display() if config.revocation_enabled else "Off",
        "notifications": "Delivery on" if config.notifications_enabled else "Delivery off",
    }
    return [
        {"key": key, "title": value[0], "description": DESCRIPTIONS[key],
         "icon": ICONS[key], "summary": summaries[key]}
        for key, value in CATEGORIES.items()
    ]


class SettingsView(LoginRequiredMixin, View):
    def get(self, request, category=None):
        return self.page(request, category)

    def post(self, request, category="general"):
        return self.page(request, category)

    def page(self, request, category):
        if not request.user.is_superuser:
            raise PermissionDenied
        instance = AlertSettings.objects.filter(pk=1).first() or AlertSettings()
        cards = settings_cards(instance)
        if category is None:
            return render(request, "netbox_certificates/settings_home.html", {"cards": cards, "config": instance})
        sections = {"certificates": "health", "services": "health", "csr": "general",
                    "background": "notifications", "retention": "notifications", "security": "health"}
        if category in sections:
            return redirect("plugins:netbox_certificates:settings_category", category=sections[category])
        if category not in CATEGORIES:
            raise PermissionDenied
        title, fields = CATEGORIES[category]
        Form = forms.modelform_factory(AlertSettings, fields=fields)
        form = Form(request.POST if request.method == "POST" else None, instance=instance)
        from copy import deepcopy
        from .preferences import PreferencesForm
        from .labels import display_label
        for name in fields:
            if name in PreferencesForm.base_fields:
                form.fields[name] = deepcopy(PreferencesForm.base_fields[name])
            field = form.fields[name]
            if name in FIELD_TEXT:
                field.label, field.help_text = FIELD_TEXT[name]
            field.label = display_label(field.label or name.replace("_", " ").capitalize())
            if isinstance(field.widget, forms.CheckboxInput):
                field.widget.attrs.update({"class": "form-check-input", "role": "switch"})
            else:
                field.widget.attrs["class"] = "form-select" if isinstance(field.widget, forms.Select) else "form-control"
            if field.help_text:
                field.widget.attrs["aria-describedby"] = f"id_{name}_helptext"
        from .services.monitoring_settings import CHECKS
        checks = ("crl", "ocsp") if category == "revocation" else sorted(CHECKS - {"crl", "ocsp"}) if category == "health" else ()
        check_rows = []
        for check in checks:
            label, description = CHECK_TEXT[check]
            for prefix, action in (("", "Check"), ("notify_", "Send alerts for")):
                name = prefix + check
                form.fields[name] = forms.BooleanField(required=False,
                    initial=instance.monitoring_defaults.get(name, check not in {"crl", "ocsp"}),
                    label=action + " " + label,
                    widget=forms.CheckboxInput(attrs={"class": "form-check-input", "aria-label": action + " " + label}))
            check_rows.append({"label": label, "description": description, "check": form[check], "notify": form["notify_" + check]})
        if request.method == "POST" and form.is_valid():
            if checks:
                instance.monitoring_defaults = {**instance.monitoring_defaults,
                    **{prefix+check:form.cleaned_data[prefix+check] for check in checks for prefix in ("", "notify_")}}
            instance = form.save(commit=False)
            instance.save(update_fields=(*fields, *(("monitoring_defaults",) if checks else ())) if not instance._state.adding else None)
            messages.success(request, "Settings saved.")
            return redirect("plugins:netbox_certificates:settings_category", category=category)
        sections = [
            (label, [form[name] for name in names], "require_san" in names)
            for label, names in GROUPS[category]
        ]
        return render(request, "netbox_certificates/settings_category.html", {
            "form": form, "title": title, "description": DESCRIPTIONS[category], "cards": cards, "config": instance,
            "category": category, "sections": sections, "check_rows": check_rows,
        })


class ActivityView(LoginRequiredMixin, View):
    """One Logs page with permission-scoped findings, checks and delivery history."""
    def get(self, request, group=None):
        if group is not None:
            from django.urls import reverse
            query = request.GET.copy()
            query["tab"] = group
            return redirect(reverse("plugins:netbox_certificates:logs") + "?" + query.urlencode())
        group = request.GET.get("tab", "events")
        if group == "findings":
            from .operational_views import HealthFindingListView
            return HealthFindingListView.as_view()(request)
        from .history_tables import HISTORY_TABLES
        from .operational_tables import AlertEventTable
        from .operational_models import AlertEvent
        definitions = {
            "checks": ("Checks", "Live endpoint comparisons and certificate revocation checks.", (
                ("service", "Service certificate checks", ServiceCheckRecord, Service, "service_id", HISTORY_TABLES["service"]),
                ("revocation", "Revocation checks", RevocationCheckRecord, Certificate, "certificate_id", HISTORY_TABLES["revocation"]),
            )),
            "events": ("Alerts & Access", "Notification deliveries and private-key access records.", (
                ("alerts", "Alert deliveries", AlertEvent, AlertEvent, None, AlertEventTable),
                ("key", "Private-key access", PrivateKeyAccessRecord, PrivateKey, "key_id", HISTORY_TABLES["key"]),
            )),
        }
        if group not in definitions:
            raise PermissionDenied
        title, description, definitions = definitions[group]
        sections = []
        for kind, label, model, target, key, table_class in definitions:
            permitted = request.user.is_superuser or request.user.has_perm("netbox_certificates.view_" + target._meta.model_name)
            if key:
                records = model.objects.all()
                if not request.user.is_superuser:
                    records = records.filter(**{key + "__in": action_queryset(target, request.user).values("pk")})
                if request.GET.get(key, "").isdigit():
                    records = records.filter(**{key: int(request.GET[key])})
            else:
                records = action_queryset(model, request.user)
            result = request.GET.get(kind + "_result")
            if result:
                records = records.filter(**{"status" if kind == "alerts" else "result": result})
            table = table_class(records, prefix=kind + "-")
            table.configure(request)
            for column in ("pk", "actions"):
                if column in table.columns:
                    table.columns.hide(column)
            def page_url(number):
                query = request.GET.copy()
                query[table.prefixed_page_field] = number
                return "?" + query.urlencode() + "#" + kind
            sections.append({"key": kind, "title": label, "table": table, "permitted": permitted, "modal": kind + "Table",
                "previous_url": page_url(table.page.previous_page_number()) if table.page.has_previous() else "",
                "next_url": page_url(table.page.next_page_number()) if table.page.has_next() else ""})
        return render(request, "netbox_certificates/activity.html", {
            "title": title, "description": description, "group": group, "sections": sections,
        })


class HistoryView(LoginRequiredMixin, View):
    def get(self, request, kind):
        if kind in {"service", "revocation", "key"}:
            from django.urls import reverse
            query = request.GET.copy()
            key = {"service": "service_id", "revocation": "certificate_id", "key": "key_id"}[kind]
            if query.get("object_id"):
                query[key] = query.pop("object_id")[-1]
            if query.get("result"):
                query[kind + "_result"] = query.pop("result")[-1]
            if query.get("page"):
                query[kind + "-page"] = query.pop("page")[-1]
            url = reverse("plugins:netbox_certificates:activity_" + ("events" if kind == "key" else "checks"))
            return redirect(url + ("?" + query.urlencode() if query else "") + "#" + kind)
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
