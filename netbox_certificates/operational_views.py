from .empty_exports import EmptyListExportMixin
from .labels import display_label
from .finding_display import finding_object_link, finding_data_display, finding_target
from collections import defaultdict
from functools import partial

from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.contrib.contenttypes.models import ContentType
from datetime import timedelta
from django.db.models import Count, Max, Q
from django.http import Http404
from django.shortcuts import redirect, render
from django.urls import reverse
from django.views import View
from netbox.forms import PrimaryModelFilterSetForm
from netbox.views import generic
from utilities.forms.fields import DynamicModelMultipleChoiceField
from utilities.forms.rendering import FieldSet

from . import views as inventory_views
from .inventory_filtersets import (
    ArtifactGroupV1FilterSet,
    BundleV1FilterSet,
    CertificateV1FilterSet,
    CSRV1FilterSet,
    PrivateKeyV1FilterSet,
)
from .operational_filtersets import (
    AlertChannelFilterSet,
    AlertEventFilterSet,
    AlertRuleFilterSet,
    HealthFindingFilterSet,
    ObjectLinkFilterSet,
    ServiceFilterSet,
)
from .operational_forms import (
    AlertChannelBulkEditForm,
    AlertChannelFilterForm,
    AlertChannelForm,
    AlertEventBulkEditForm,
    AlertEventFilterForm,
    AlertRuleBulkEditForm,
    AlertRuleFilterForm,
    AlertRuleForm,
    HealthFindingBulkEditForm,
    HealthFindingFilterForm,
    ObjectLinkBulkEditForm,
    ObjectLinkFilterForm,
    ObjectLinkForm,
    ServiceBulkEditForm,
    ServiceFilterForm,
    ServiceForm,
)
from .models import ArtifactGroup, Bundle, Certificate, CSR, PrivateKey, CertificateAuthority, CertificateTemplate
from .permissions import PLUGIN_PERMISSION, action_queryset, object_allowed
from .operational_models import (
    AlertChannel,
    AlertSettings,
    AlertEvent,
    AlertRule,
    HealthFinding,
    ObjectLink,
    Service,
)
from .operational_tables import (
    AlertChannelTable,
    AlertEventTable,
    AlertRuleTable,
    HealthFindingTable,
    ObjectLinkTable,
    ServiceTable,
)


FULL_ACTIONS = inventory_views.CertificateListView.actions
NO_RENAME_ACTIONS = tuple(
    action for action in FULL_ACTIONS
    if getattr(action, "__name__", "") != "BulkRename"
)
SYSTEM_ACTIONS = tuple(
    action for action in FULL_ACTIONS
    if getattr(action, "__name__", "") not in {"AddObject", "BulkRename"}
)


def _base_filter_form(view_class):
    """Use the inventory filter form as the base for relationship filters."""

    return getattr(view_class, "filterset_form", None) or PrimaryModelFilterSetForm


_ArtifactGroupBaseFilterForm = _base_filter_form(inventory_views.ArtifactGroupListView)
_CertificateBaseFilterForm = _base_filter_form(inventory_views.CertificateListView)
_PrivateKeyBaseFilterForm = _base_filter_form(inventory_views.PrivateKeyListView)
_CSRBaseFilterForm = _base_filter_form(inventory_views.CSRListView)
_BundleBaseFilterForm = _base_filter_form(inventory_views.BundleListView)


def _extend_fieldsets(base, *names):
    existing = tuple(getattr(base, "fieldsets", ()) or ())
    return existing + (FieldSet(*names, name="Certificate Management"),)


class ArtifactGroupV1FilterForm(_ArtifactGroupBaseFilterForm):
    model = ArtifactGroup
    service_id = DynamicModelMultipleChoiceField(
        queryset=Service.objects.all(), required=False, label="Service"
    )
    fieldsets = _extend_fieldsets(_ArtifactGroupBaseFilterForm, "service_id")


class CertificateV1FilterForm(_CertificateBaseFilterForm):
    model = Certificate
    service_id = DynamicModelMultipleChoiceField(
        queryset=Service.objects.all(), required=False, label="Service"
    )
    fieldsets = _extend_fieldsets(_CertificateBaseFilterForm, "service_id")


class PrivateKeyV1FilterForm(_PrivateKeyBaseFilterForm):
    model = PrivateKey
    service_id = DynamicModelMultipleChoiceField(
        queryset=Service.objects.all(), required=False, label="Service"
    )
    fieldsets = _extend_fieldsets(_PrivateKeyBaseFilterForm, "service_id")


class CSRV1FilterForm(_CSRBaseFilterForm):
    model = CSR
    service_id = DynamicModelMultipleChoiceField(
        queryset=Service.objects.all(), required=False, label="Service"
    )
    fieldsets = _extend_fieldsets(_CSRBaseFilterForm, "service_id")


class BundleV1FilterForm(_BundleBaseFilterForm):
    model = Bundle
    service_id = DynamicModelMultipleChoiceField(
        queryset=Service.objects.all(), required=False, label="Service"
    )
    fieldsets = _extend_fieldsets(_BundleBaseFilterForm, "service_id")


class CertificateListView(inventory_views.CertificateListView):
    filterset = CertificateV1FilterSet
    filterset_form = CertificateV1FilterForm


class PrivateKeyListView(inventory_views.PrivateKeyListView):
    filterset = PrivateKeyV1FilterSet
    filterset_form = PrivateKeyV1FilterForm


class CSRListView(inventory_views.CSRListView):
    filterset = CSRV1FilterSet
    filterset_form = CSRV1FilterForm


class BundleListView(inventory_views.BundleListView):
    filterset = BundleV1FilterSet
    filterset_form = BundleV1FilterForm


class VaultInventoryMixin:
    @staticmethod
    def _visible(queryset, user):
        return queryset.restrict(user, "view") if hasattr(queryset, "restrict") else queryset

    def get_vault_context(self, request):
        certificates = self._visible(Certificate.objects.all(), request.user)
        private_keys = self._visible(PrivateKey.objects.all(), request.user)
        csrs = self._visible(CSR.objects.all(), request.user)
        bundles = self._visible(Bundle.objects.all(), request.user)

        from .inventory_export import export_choices
        cards = []
        for label, model in (
            ("Certificates", Certificate), ("Certificate Authorities", CertificateAuthority),
            ("Private Keys", PrivateKey), ("CSRs", CSR), ("Bundles", Bundle),
            ("Services", Service), ("Certificate Templates", CertificateTemplate), ("Groups", ArtifactGroup),
        ):
            if request.user.has_perm(f"netbox_certificates.view_{model._meta.model_name}"):
                url = reverse(f"plugins:netbox_certificates:{model._meta.model_name}_list")
                cards.append((label, action_queryset(model, request.user).count(), url))
        return {
            "vault_cards": cards,
            "can_export_inventory": bool(export_choices(request.user)),
            "lifecycle_counts": list(certificates.values("lifecycle").annotate(total=Count("pk")).order_by("lifecycle")),
            "revocation_counts": list(certificates.values("revocation_status").annotate(total=Count("pk")).order_by("revocation_status")),
            "delivery_counts": list(self._visible(AlertEvent.objects.all(),request.user).values("status").annotate(total=Count("pk")).order_by("status")),
            "unassigned_certificates": certificates.filter(services__isnull=True).distinct().count(),
            "unassigned_private_keys": private_keys.filter(services__isnull=True).distinct().count(),
            "unassigned_csrs": csrs.filter(services__isnull=True).distinct().count(),
            "unassigned_bundles": bundles.filter(services__isnull=True).distinct().count(),
        }

class ArtifactGroupTreeListView(LoginRequiredMixin, View):
    queryset = ArtifactGroup.objects.all()
    filterset = ArtifactGroupV1FilterSet
    filterset_form = ArtifactGroupV1FilterForm
    template_name = "generic/object_list.html"

    def get(self, request):
        if not request.user.has_perm("netbox_certificates.view_artifactgroup"):
            raise PermissionDenied
        return render(request, self.template_name, self.get_extra_context(request))

    def get_extra_context(self, request):
        context = {}

        visible = self.queryset.restrict(request.user, "view") if hasattr(self.queryset, "restrict") else self.queryset
        tree_filter = ArtifactGroupV1FilterSet(request.GET, queryset=visible, request=request)
        visible = tree_filter.qs if tree_filter.is_valid() else visible.none()
        groups = list(visible.select_related("parent").distinct().order_by("name"))
        children = defaultdict(list)
        by_id = {group.pk: group for group in groups}
        for group in groups:
            children[group.parent_id].append(group)

        # One query per object type; list only members the user can view.
        counts, members = {}, defaultdict(list)
        for name, model in (("certificates", Certificate), ("private_keys", PrivateKey),
                            ("csrs", CSR), ("bundles", Bundle), ("services", Service)):
            counts[name] = defaultdict(int)
            rows = action_queryset(model, request.user, "view").filter(groups__in=by_id).values("pk", "name", "groups").distinct().order_by("name")
            for row in rows:
                obj = model(pk=row["pk"], name=row["name"])
                counts[name][row["groups"]] += 1
                members[row["groups"]].append({"name": obj.name, "url": obj.get_absolute_url(),
                                              "icon": {"certificates": "certificate-outline", "private_keys": "key-outline", "csrs": "file-document-edit-outline", "bundles": "package-variant-closed", "services": "server-network"}[name],
                                              "type": display_label(str(model._meta.verbose_name).title())})

        def relation_count(group, name):
            return counts[name].get(group.pk, 0)

        def node(group):
            artifact_count = sum(
                relation_count(group, name)
                for name in ("certificates", "private_keys", "csrs", "bundles")
            )
            return {
                "id": group.pk,
                "group_type": group.group_type,
                "group_type_display": group.get_group_type_display(),
                "name": str(group),
                "url": group.get_absolute_url(),
                "parent_id": group.parent_id,
                "children": [node(child) for child in sorted(children[group.pk], key=lambda item: str(item).lower())],
                "service_count": relation_count(group, "services"),
                "artifact_count": artifact_count,
                "members": members[group.pk],
            }

        roots = [group for group in groups if not group.parent_id or group.parent_id not in by_id]
        context["group_types"] = ArtifactGroup._meta.get_field("group_type").choices
        context["filter_errors"] = tree_filter.errors
        context["group_tree"] = [node(group) for group in sorted(roots, key=lambda item: str(item).lower())]
        return context


class V1ObjectView(generic.ObjectView):
    template_name = "netbox_certificates/inventory_object.html"
    detail_fields = ()

    def get_extra_context(self, request, instance):
        rows = []
        for field_name in self.detail_fields:
            try:
                field = instance._meta.get_field(field_name)
                label = display_label(str(field.verbose_name).title())
            except Exception:
                label = display_label(field_name.replace("_", " ").title())
            value = getattr(instance, field_name, None)
            if hasattr(value, "all"):
                items = value.all()
                if hasattr(items, "restrict"):
                    items = items.restrict(request.user, "view")
                value = ", ".join(str(item) for item in items)
            elif hasattr(value, "_meta") and not object_allowed(request.user, value):
                value = None
            if isinstance(value, list):
                value = ", ".join(map(str, value))
            rows.append((label, value))
        return {"detail_rows": rows}


class ServiceListView(EmptyListExportMixin, generic.ObjectListView):
    queryset = Service.objects.all()
    table = ServiceTable
    filterset = ServiceFilterSet
    filterset_form = ServiceFilterForm
    actions = FULL_ACTIONS
    template_name = "netbox_certificates/service_list.html"


class ServiceView(V1ObjectView):
    queryset = Service.objects.all()
    detail_fields = (
        "name", "status", "service_type", "other_type", "deployment", "environment",
        "protocol", "primary_url", "additional_urls", "hostname", "port", "sni_name",
        "criticality", "external_reference", "contact", "enabled", "certificate_check_enabled",
        "owner", "description", "comments",
    )

    def get_extra_context(self, request, instance):
        context = super().get_extra_context(request, instance)
        service_type = ContentType.objects.get_for_model(instance, for_concrete_model=False)
        context["object_links"] = ObjectLink.objects.filter(
            source_type=service_type,
            source_object_id=instance.pk,
            enabled=True,
        ).select_related("target_type")
        return context


class ServiceEditView(generic.ObjectEditView):
    queryset = Service.objects.all()
    form = ServiceForm
    template_name = "netbox_certificates/service_edit.html"


class ServiceDeleteView(generic.ObjectDeleteView):
    queryset = Service.objects.all()


class ServiceBulkEditView(generic.BulkEditView):
    queryset = Service.objects.all()
    filterset = ServiceFilterSet
    table = ServiceTable
    form = ServiceBulkEditForm


class ServiceBulkRenameView(generic.BulkRenameView):
    queryset = Service.objects.all()


class ServiceBulkDeleteView(generic.BulkDeleteView):
    queryset = Service.objects.all()
    filterset = ServiceFilterSet
    table = ServiceTable


class HealthFindingListView(VaultInventoryMixin, LoginRequiredMixin, View):
    queryset = HealthFinding.objects.all()
    table = HealthFindingTable
    filterset = HealthFindingFilterSet
    filterset_form = HealthFindingFilterForm
    actions = SYSTEM_ACTIONS
    template_name = "netbox_certificates/findings_log.html"
    permission_required = "netbox_certificates.view_healthfinding"

    def get(self, request):
        if not request.user.has_perm(self.permission_required):
            raise PermissionDenied
        from .finding_catalog import monitored_findings
        settings = AlertSettings.objects.filter(pk=1).first() or AlertSettings()
        visible = action_queryset(HealthFinding, request.user, "view")
        monitored = monitored_findings(visible, settings)
        filtered = HealthFindingFilterSet(request.GET, queryset=visible, request=request)
        from .preferences import get_preferences
        preferences = get_preferences()
        context = self.get_extra_context(request, monitored)
        context.update(self.get_vault_context(request))
        context["vault_preferences"] = preferences
        context["filter_form"] = HealthFindingFilterForm(request.GET or None)
        context["filter_errors"] = filtered.errors
        table = HealthFindingTable(filtered.qs if filtered.is_valid() else visible.none())
        table.configure(request)
        table.paginate(per_page=preferences.vault_findings_per_page, page=Paginator(filtered.qs if filtered.is_valid() else visible.none(), preferences.vault_findings_per_page).get_page(request.GET.get("page")).number)
        if not (request.user.has_perm("netbox_certificates.change_healthfinding") or request.user.has_perm("netbox_certificates.delete_healthfinding")):
            table.columns.hide("pk")
        table.columns.hide("actions")
        if not preferences.vault_show_evidence:
            table.columns.hide("evidence")
        context["table"] = table
        context["findings"] = Paginator(filtered.qs if filtered.is_valid() else visible.none(), preferences.vault_findings_per_page).get_page(request.GET.get("page"))
        for finding in context["findings"]:
            finding.affected_link = finding_object_link(finding.affected_object, request.user)
            finding.related_link = finding_object_link(finding.related_object, request.user)
            finding.details_display = finding_data_display(finding.details)
            finding.evidence_display = finding_data_display(finding.evidence) if preferences.vault_show_evidence else ""
        query = request.GET.copy()
        query.pop("page", None)
        context["filter_query"] = query.urlencode()
        from .services.expiry import expiry_state
        certificates = action_queryset(Certificate, request.user, "view").only("pk","name","valid_from","valid_to","status","trigger_unit","alert_trigger").order_by("valid_to")
        counts = dict.fromkeys(("healthy", "warning", "critical", "expired", "unknown"), 0)
        upcoming = []
        for cert in certificates.iterator() if preferences.vault_show_expiration else ():
            state = expiry_state(cert, warning_days=preferences.expiration_warning_days)
            counts[state["level"]] += 1
            if state["level"] in {"warning", "critical", "expired"} and len(upcoming) < preferences.vault_expiration_limit:
                upcoming.append((cert, state))
        from .dashboard_activity import activity_summary
        context.update(activity_summary(request.user))
        context.update(counts=counts, upcoming=upcoming)
        from django.db.models import Case, When, Value, IntegerField
        priority = Case(*[When(severity=value, then=Value(i)) for i, value in enumerate(("critical", "high", "warning", "medium", "info"))], default=Value(5), output_field=IntegerField())
        context["priority_findings"] = monitored.filter(status__in=("active", "acknowledged")).order_by(priority, "-last_detected")[:8]
        context["scan_settings"] = settings
        if request.user.has_perm("netbox_certificates.view_alertevent"):
            from django.utils.timezone import now
            events = action_queryset(AlertEvent, request.user, "view")
            context["monitor_delivery"] = events.aggregate(
                delivered=Max("delivered_at"),
                failures=Count("pk", filter=Q(status="failed", created__gte=now() - timedelta(days=1))),
            )
        if settings.monitoring_enabled and settings.revocation_enabled and request.user.has_perm("netbox_certificates.view_certificate"):
            from .jobs import due_revocations
            context["monitor_revocation"] = due_revocations(certificates, settings).aggregate(
                pending=Count("pk", filter=Q(revocation_checked_at__isnull=True)),
                overdue=Count("pk", filter=Q(revocation_checked_at__isnull=False)),
            )

        health=context["health_counts"]
        context["health_buckets"]={"Critical":health["critical"]+health["high"],"Warning":health["medium"]+health["warning"],"Information":health["info"]}
        total = sum(counts.values()) or 1
        context["expiration_chart"] = [
            {"state": state, "count": count, "width": round(count * 100 / total, 2)}
            for state, count in counts.items()
        ]
        response = render(request, self.template_name, context)
        response["Cache-Control"] = "private, no-store"
        return response

    def get_extra_context(self, request, monitored):
        active = monitored.filter(status__in=("active", "acknowledged"))
        return {
            "health_counts": {
                "critical": active.filter(severity="critical").count(),
                "high": active.filter(severity="high").count(),
                "medium": active.filter(severity="medium").count(),
                "warning": active.filter(severity="warning").count(),
                "info": active.filter(severity="info").count(),
                "total": active.count(),
            },
            "health_categories": list(
                active.values("category").annotate(total=Count("pk")).order_by("-total", "category")
            ),
        }


class HealthFindingView(V1ObjectView):
    queryset = HealthFinding.objects.all()
    actions = tuple(action for action in generic.ObjectView.actions if action.__name__ != "CloneObject")
    detail_fields = (
        "severity", "status", "category", "code", "summary",
        "related_object", "details", "evidence", "fingerprint",
        "first_detected", "last_detected", "occurrence_count", "resolved_at", "owner", "description", "comments",
    )

    def get_extra_context(self, request, instance):
        context = super().get_extra_context(request, instance)
        replacements = {
            "related_object": finding_object_link(instance.related_object, request.user),
            "details": finding_data_display(instance.details),
            "evidence": finding_data_display(instance.evidence),
        }
        context["detail_rows"] = [("Affected Object", finding_target(instance, request.user))] + [
            (label, replacements.get(field, value))
            for field, (label, value) in zip(self.detail_fields, context["detail_rows"])
        ]
        return context


class FindingWorkflowPermissionMixin:
    def dispatch(self, request, *args, **kwargs):
        action = {"acknowledged": "acknowledge", "ignored": "ignore", "resolved": "resolve"}.get(request.POST.get("status"))
        if request.method == "POST" and action:
            allowed = action_queryset(HealthFinding, request.user, action)
            self.queryset = self.queryset.filter(Q(status=request.POST["status"]) | Q(pk__in=allowed))
        return super().dispatch(request, *args, **kwargs)


class HealthFindingEditView(FindingWorkflowPermissionMixin, generic.ObjectEditView):
    queryset = HealthFinding.objects.all()
    from .operational_forms import HealthFindingForm as form
    template_name = "netbox_certificates/healthfinding_edit.html"

    def get_extra_context(self, request, instance):
        return {"affected_target": finding_target(instance, request.user)}


class HealthFindingDeleteView(generic.ObjectDeleteView):
    queryset = HealthFinding.objects.all()


class HealthFindingBulkEditView(FindingWorkflowPermissionMixin, generic.BulkEditView):
    queryset = HealthFinding.objects.all()
    filterset = HealthFindingFilterSet
    table = HealthFindingTable
    form = HealthFindingBulkEditForm


class HealthFindingBulkDeleteView(generic.BulkDeleteView):
    queryset = HealthFinding.objects.all()
    filterset = HealthFindingFilterSet
    table = HealthFindingTable


class HealthRefreshView(LoginRequiredMixin, View):
    def post(self, request):
        if not (
            request.user.is_superuser
            or request.user.has_perm("netbox_certificates.run_healthscan_healthfinding")
        ):
            raise Http404
        from .services.health import refresh_health_findings
        result = refresh_health_findings()
        messages.success(request, f"Health scan complete: {result['active']} active findings.")
        return redirect("plugins:netbox_certificates:dashboard")


class ObjectLinkListView(EmptyListExportMixin, generic.ObjectListView):
    queryset = ObjectLink.objects.all()
    table = ObjectLinkTable
    filterset = ObjectLinkFilterSet
    filterset_form = ObjectLinkFilterForm
    actions = NO_RENAME_ACTIONS
    template_name = "netbox_certificates/objectlink_list.html"


class ObjectLinkView(V1ObjectView):
    queryset = ObjectLink.objects.all()
    detail_fields = (
        "source", "target", "relationship", "label", "enabled", "owner", "description", "comments",
    )

    def get(self, request, **kwargs):
        link = self.get_object(**kwargs)
        for endpoint in (link.source, link.target):
            if endpoint is not None and object_allowed(request.user, endpoint):
                return redirect(endpoint.get_absolute_url())
        raise PermissionDenied


class ObjectLinkEditView(generic.ObjectEditView):
    queryset = ObjectLink.objects.filter(automatic=False)
    form = ObjectLinkForm
    default_return_url = "plugins:netbox_certificates:dashboard"

    def dispatch(self, request, *args, **kwargs):
        self.form = partial(ObjectLinkForm, user=request.user)
        return super().dispatch(request, *args, **kwargs)


class ObjectLinkDeleteView(generic.ObjectDeleteView):
    queryset = ObjectLink.objects.filter(automatic=False)
    default_return_url = "plugins:netbox_certificates:dashboard"


class ObjectLinkBulkEditView(generic.BulkEditView):
    queryset = ObjectLink.objects.filter(automatic=False)
    filterset = ObjectLinkFilterSet
    table = ObjectLinkTable
    form = ObjectLinkBulkEditForm


class ObjectLinkBulkDeleteView(generic.BulkDeleteView):
    queryset = ObjectLink.objects.filter(automatic=False)
    filterset = ObjectLinkFilterSet
    table = ObjectLinkTable


class AlertRuleListView(EmptyListExportMixin, generic.ObjectListView):
    queryset = AlertRule.objects.all()
    table = AlertRuleTable
    filterset = AlertRuleFilterSet
    filterset_form = AlertRuleFilterForm
    actions = FULL_ACTIONS
    template_name = "netbox_certificates/alertrule_list.html"


class AlertRuleView(V1ObjectView):
    queryset = AlertRule.objects.all()
    detail_fields = (
        "name", "enabled", "severities", "statuses",
        "cooldown_minutes", "repeat_minutes", "notify_on_recovery", "channels",
        "owner", "description", "comments",
    )

    def get_extra_context(self, request, instance):
        from .finding_catalog import trigger_summary
        context = super().get_extra_context(request, instance)
        context["detail_rows"].insert(2, ("Triggers", trigger_summary(instance)))
        return context


class AlertRuleEditView(generic.ObjectEditView):
    queryset = AlertRule.objects.all()
    form = AlertRuleForm


class AlertRuleDeleteView(generic.ObjectDeleteView):
    queryset = AlertRule.objects.all()


class AlertRuleBulkEditView(generic.BulkEditView):
    queryset = AlertRule.objects.all()
    filterset = AlertRuleFilterSet
    table = AlertRuleTable
    form = AlertRuleBulkEditForm


class AlertRuleBulkRenameView(generic.BulkRenameView):
    queryset = AlertRule.objects.all()


class AlertRuleBulkDeleteView(generic.BulkDeleteView):
    queryset = AlertRule.objects.all()
    filterset = AlertRuleFilterSet
    table = AlertRuleTable


class AlertChannelListView(EmptyListExportMixin, generic.ObjectListView):
    queryset = AlertChannel.objects.all()
    table = AlertChannelTable
    filterset = AlertChannelFilterSet
    filterset_form = AlertChannelFilterForm
    actions = FULL_ACTIONS
    template_name = "netbox_certificates/alertchannel_list.html"


class AlertChannelView(V1ObjectView):
    queryset = AlertChannel.objects.all()
    detail_fields = (
        "name", "enabled", "channel_type", "recipients",
        "smtp_host", "smtp_port", "smtp_username", "smtp_use_tls", "smtp_use_ssl",
        "from_email", "subject_prefix", "owner", "description", "comments",
    )

    def get_extra_context(self, request, instance):
        common = ("name", "enabled", "channel_type", "retry_attempts", "retry_backoff_seconds")
        destinations = {
            "email": ("recipients", "smtp_host", "smtp_port", "smtp_username", "smtp_use_tls", "smtp_use_ssl", "smtp_verify_tls", "from_email", "subject_prefix"),
            "webhook": ("webhook_method", "webhook_verify_tls"),
            "mattermost": ("mattermost_url", "mattermost_channel_id", "mattermost_verify_tls", "mattermost_ca_bundle", "mattermost_timeout", "mattermost_mentions"),
        }
        self.detail_fields = common + destinations.get(instance.channel_type, ()) + ("owner", "description", "comments")
        return super().get_extra_context(request, instance)


class AlertChannelEditView(generic.ObjectEditView):
    template_name = "netbox_certificates/alertchannel_edit.html"
    queryset = AlertChannel.objects.all()
    form = AlertChannelForm


class AlertChannelDeleteView(generic.ObjectDeleteView):
    queryset = AlertChannel.objects.all()


class AlertChannelBulkEditView(generic.BulkEditView):
    queryset = AlertChannel.objects.all()
    filterset = AlertChannelFilterSet
    table = AlertChannelTable
    form = AlertChannelBulkEditForm


class AlertChannelBulkRenameView(generic.BulkRenameView):
    queryset = AlertChannel.objects.all()


class AlertChannelBulkDeleteView(generic.BulkDeleteView):
    queryset = AlertChannel.objects.all()
    filterset = AlertChannelFilterSet
    table = AlertChannelTable


class AlertEventListView(EmptyListExportMixin, generic.ObjectListView):
    queryset = AlertEvent.objects.all()
    table = AlertEventTable
    filterset = AlertEventFilterSet
    filterset_form = AlertEventFilterForm
    actions = SYSTEM_ACTIONS
    template_name = "netbox_certificates/alertevent_list.html"


class AlertEventView(V1ObjectView):
    queryset = AlertEvent.objects.all()
    actions = ()
    detail_fields = (
        "status", "rule", "channel", "finding", "delivered_at", "error",
        "payload_summary", "owner", "description", "comments",
    )


class AlertEventBulkEditView(generic.BulkEditView):
    queryset = AlertEvent.objects.all()
    filterset = AlertEventFilterSet
    table = AlertEventTable
    form = AlertEventBulkEditForm


class AlertEventBulkDeleteView(generic.BulkDeleteView):
    queryset = AlertEvent.objects.all()
    filterset = AlertEventFilterSet
    table = AlertEventTable


class AlertChannelTestView(LoginRequiredMixin, View):
    def post(self, request, pk):
        channel = action_queryset(AlertChannel, request.user, "test").filter(pk=pk).first()
        if channel is None and not request.user.is_superuser:
            raise Http404
        if channel is None:
            channel = AlertChannel.objects.filter(pk=pk).first()
        if channel is None:
            raise Http404
        from .services.alerts import send_test_channel
        try:
            send_test_channel(channel)
        except Exception as exc:
            from .services.delivery_errors import diagnostic
            messages.error(request, diagnostic(exc) + " See Logs > Alert deliveries.")
        else:
            messages.success(request, "Alert channel test delivered successfully.")
        return redirect(channel.get_absolute_url())


class AlertRuleTestView(LoginRequiredMixin, View):
    def post(self, request, pk):
        rule = action_queryset(AlertRule, request.user, "test").filter(pk=pk).first()
        if rule is None and not request.user.is_superuser:
            raise Http404
        if rule is None:
            rule = AlertRule.objects.filter(pk=pk).first()
        if rule is None:
            raise Http404
        from .services.alerts import dispatch_alerts
        result = dispatch_alerts(rule_ids=[rule.pk], bypass_cooldown=True, user=request.user)
        messages.success(
            request,
            f"Rule test finished: {result['delivered']} delivered, {result['failed']} failed, {result['skipped']} skipped.",
        )
        return redirect(rule.get_absolute_url())


class DashboardView(HealthFindingListView):
    permission_required = PLUGIN_PERMISSION
    template_name = "netbox_certificates/overview.html"
