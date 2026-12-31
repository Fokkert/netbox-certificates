"""Native, paginated related inventory and permission-scoped metadata tabs."""
from django.contrib.contenttypes.models import ContentType
from django.db.models import Q
from django import forms
from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.shortcuts import redirect
from django.urls import path
from netbox.views import generic
from utilities.views import ViewTab, register_model_view
from . import models, tables
from . import operational_tables
from .settings_catalog import CHECK_TEXT
from .permissions import action_queryset, object_allowed

INVENTORY = {
    "certificate": (models.Certificate, tables.CertificateTable, "certificates"),
    "privatekey": (models.PrivateKey, tables.PrivateKeyTable, "private_keys"),
    "csr": (models.CSR, tables.CSRTable, "csrs"),
    "bundle": (models.Bundle, tables.BundleTable, "bundles"),
    "artifactgroup": (models.ArtifactGroup, tables.ArtifactGroupTable, "groups"),
    "service": (models.Service, operational_tables.ServiceTable, "services"),
}
ROUTES = {"certificate":"certificates", "privatekey":"private-keys", "csr":"csrs", "bundle":"bundles", "artifactgroup":"groups", "service":"services"}


def visible_count(parent, child, relation):
    from netbox.context import current_request
    request=current_request.get()
    if request is None:
        return 0
    counts=getattr(parent,"_ncm_related_counts",{})
    if relation not in counts:
        counts[relation]=children(parent,child,relation).restrict(request.user,"view").count()
        parent._ncm_related_counts=counts
    return counts[relation]


def children(parent, child, relation):
    # Prefer the declared relationship. SPKI lists explicitly mean key matching.
    manager = getattr(parent,relation,None)
    if manager is not None and hasattr(manager,"all"):
        return manager.all()
    if isinstance(parent,models.ArtifactGroup):
        return child.objects.filter(groups=parent)
    if child is models.ArtifactGroup and hasattr(parent,"groups"):
        return parent.groups.all()
    if child is models.Certificate and isinstance(parent,models.Bundle):
        return child.objects.filter(Q(pk=parent.certificate_id)|Q(chain_in_bundles=parent)).distinct()
    if isinstance(parent,models.Bundle) and child in (models.PrivateKey,models.CSR):
        return child.objects.filter(pk=parent.private_key_id if child is models.PrivateKey else parent.csr_id)
    if child is models.Bundle:
        fields={models.Certificate:"certificate",models.CSR:"csr",models.PrivateKey:"private_key"}
        if isinstance(parent,models.Certificate):
            return child.objects.filter(Q(certificate=parent)|Q(chain_certificates=parent)).distinct()
        if type(parent) in fields:
            return child.objects.filter(**{fields[type(parent)]:parent})
    if child is models.Service and hasattr(parent,"services"):
        return parent.services.all()
    if hasattr(parent,"public_key_fingerprint") and hasattr(child,"public_key_fingerprint"):
        if not parent.public_key_fingerprint:
            return child.objects.none()
        return child.objects.filter(public_key_fingerprint=parent.public_key_fingerprint).exclude(pk=parent.pk) if type(parent) is child else child.objects.filter(public_key_fingerprint=parent.public_key_fingerprint)
    return child.objects.none()


class RelatedView(generic.ObjectChildrenView):
    relation = None
    actions = ()

    def get_children(self,request,parent):
        return children(parent,self.child_model,self.relation).restrict(request.user,"view")

    def get_extra_context(self, request, instance):
        return {"base_template":"netbox_certificates/object_subpage.html"}


OBJECT_CHECKS = {
    "certificate": ("expiration", "chain", "cryptography", "compliance", "key_reuse", "service", "crl", "ocsp"),
    "privatekey": ("cryptography", "key_reuse", "chain"),
    "csr": ("cryptography", "compliance", "key_reuse", "chain"),
    "service": ("service", "key_reuse"),
    "bundle": ("bundle", "chain"),
}


class OverrideView(generic.ObjectView):
    template_name = "netbox_certificates/metadata_tab.html"
    section = "monitoring"

    @property
    def notifications(self):
        return self.section == "notifications"

    @property
    def field(self):
        return "notification_overrides" if self.notifications else "monitoring_overrides"

    def preferences(self, instance, data=None):
        from .model_mixins import OVERRIDES
        saved = getattr(instance, self.field)
        prefix = "notify" if self.notifications else "monitor"
        form = forms.Form(data)
        for check in OBJECT_CHECKS[instance._meta.model_name]:
            label = CHECK_TEXT[check][0]
            form.fields[f"{prefix}_{check}"] = forms.ChoiceField(
                label=label, choices=OVERRIDES, initial=saved.get(check, "inherit"),
                widget=forms.Select(attrs={"class": "form-select", "aria-label": label}),
            )
        return form

    def post(self, request, **kwargs):
        instance = self.get_object(**kwargs)
        if not object_allowed(request.user, instance, "change"):
            raise PermissionDenied
        form = self.preferences(instance, request.POST)
        reset = request.POST.get("reset") == "inherit"
        if not reset and not form.is_valid():
            messages.error(request, "Select Inherit, Enabled, or Disabled for each check.")
            return redirect(request.path)
        instance.snapshot()
        values = dict(getattr(instance, self.field))
        for name in form.fields:
            check = name.split("_", 1)[1]
            value = "inherit" if reset else form.cleaned_data[name]
            if value == "inherit":
                values.pop(check, None)
            else:
                values[check] = value
        setattr(instance, self.field, values)
        instance.full_clean()
        instance.save(update_fields=[self.field, "last_updated"])
        messages.success(request, f"{self.section.title()} preferences saved.")
        return redirect(request.path)

    def get_extra_context(self, request, instance):
        from .services.monitoring_settings import enabled
        from .operational_models import AlertSettings
        config = AlertSettings.objects.filter(pk=1).first() or AlertSettings()
        rows = []
        for field in self.preferences(instance):
            check = field.name.split("_", 1)[1]
            key = ("notify_" if self.notifications else "") + check
            rows.append({
                "field": field,
                "default": config.monitoring_defaults.get(key, check not in ("crl", "ocsp")),
                "effective": enabled(instance, check, notifications=self.notifications, settings=config),
            })
        context = {"section": self.section, "rows": rows, "can_change": object_allowed(request.user, instance, "change")}
        if isinstance(instance, models.Certificate) and not self.notifications:
            from datetime import timedelta
            context.update(
                is_certificate=True,
                revocation_urls={method: instance.parsed_metadata.get(method+"_urls", []) for method in ("crl", "ocsp")},
                next_revocation_check=instance.revocation_checked_at + timedelta(hours=config.revocation_interval_hours)
                    if instance.revocation_checked_at else None,
            )
        return context


class ExtensionsView(generic.ObjectView):
    template_name = "netbox_certificates/extensions.html"

    def get_extra_context(self, request, instance):
        from .extension_display import extension_groups
        if not isinstance(instance, models.PrivateKey):
            return {"sources": [(instance, "", extension_groups(instance.parsed_metadata))]}
        # A key has no extensions of its own. Only read public metadata of visible SPKI matches.
        sources = []
        if instance.public_key_fingerprint:
            for model, kind in ((models.Certificate, "Certificate"), (models.CSR, "CSR")):
                matches = action_queryset(model, request.user).filter(
                    public_key_fingerprint=instance.public_key_fingerprint
                ).only("pk", "name", "parsed_metadata").order_by("name", "pk")
                sources.extend((item, kind, extension_groups(item.parsed_metadata)) for item in matches)
        return {"sources": sources, "is_key": True}


class LinksView(generic.ObjectChildrenView):
    child_model = models.ObjectLink
    table = operational_tables.ObjectLinkTable
    actions = ()
    template_name = "netbox_certificates/object_links_tab.html"

    def get_extra_context(self, request, instance):
        return {"base_template":"netbox_certificates/object_subpage.html"}

    def get_children(self,request,parent):
        ct=ContentType.objects.get_for_model(parent)
        links=models.ObjectLink.objects.restrict(request.user,"view").filter(Q(source_type=ct,source_object_id=parent.pk)|Q(target_type=ct,target_object_id=parent.pk)).select_related("source_type","target_type")
        visible=[link.pk for link in links if object_allowed(request.user,link.source) and object_allowed(request.user,link.target)]
        return links.filter(pk__in=visible)


class HealthView(RelatedView):
    child_model = models.HealthFinding
    table = operational_tables.HealthFindingTable

    def get_children(self, request, parent):
        return self.child_model.objects.restrict(request.user,"view").filter(
            object_type=ContentType.objects.get_for_model(parent),object_id=parent.pk)


urlpatterns = [
    path(f"{route}/<int:pk>/journal/", generic.ObjectJournalView.as_view(
        base_template="netbox_certificates/object_subpage.html"), {"model": model},
        name=f"{model._meta.model_name}_journal")
    for route, model in (("alerts", models.AlertRule), ("alerts/channels", models.AlertChannel))
]
for parent_name,(parent,_,_) in INVENTORY.items():
    urlpatterns.append(path(f"{ROUTES[parent_name]}/<int:pk>/journal/",
        generic.ObjectJournalView.as_view(base_template="netbox_certificates/object_subpage.html"),
        {"model":parent},name=f"{parent_name}_journal"))
    if parent is models.Service:
        urlpatterns.append(path("services/<int:pk>/changelog/",
            generic.ObjectChangeLogView.as_view(base_template="netbox_certificates/object_subpage.html"),
            {"model":parent},name="service_changelog"))
    if parent is not models.ArtifactGroup:
        view=type(f"{parent.__name__}HealthView",(HealthView,),{"__module__":__name__,"queryset":parent.objects.all(),
            "tab":ViewTab(label="Health",permission="netbox_certificates.view_healthfinding")})
        register_model_view(parent,"health")(view)
        urlpatterns.append(path(f"{ROUTES[parent_name]}/<int:pk>/health/",view.as_view(),name=f"{parent_name}_health"))
    for child_name,(child,table,relation) in INVENTORY.items():
        if parent is child:
            continue
        name=f"{parent.__name__}{child.__name__}RelatedView"
        view=type(name,(RelatedView,),{"__module__":__name__,"queryset":parent.objects.all(),"child_model":child,"table":table,"relation":relation,
            "tab":ViewTab(label="CSRs" if child is models.CSR else str(child._meta.verbose_name_plural).title(),permission=f"netbox_certificates.view_{child_name}",
                          badge=lambda obj,c=child,r=relation:visible_count(obj,c,r),hide_if_empty=True)})
        register_model_view(parent,relation)(view)
        urlpatterns.append(path(f"{ROUTES[parent_name]}/<int:pk>/{relation}/",view.as_view(),name=f"{parent_name}_{relation}"))
    view=type(f"{parent.__name__}LinksView",(LinksView,),{"__module__":__name__,"queryset":parent.objects.all(),"tab":ViewTab(label="Object Links",permission="netbox_certificates.view_objectlink")})
    register_model_view(parent,"links")(view)
    urlpatterns.append(path(f"{ROUTES[parent_name]}/<int:pk>/links/",view.as_view(),name=f"{parent_name}_links"))
    for section, label, base in (
        ("extensions", "X.509 Extensions", ExtensionsView),
        ("monitoring", "Monitoring", OverrideView),
        ("notifications", "Notifications", OverrideView),
    ):
        if section == "extensions":
            if parent not in (models.Certificate, models.CSR, models.PrivateKey):
                continue
        elif parent_name not in OBJECT_CHECKS:
            continue
        view = type(f"{parent.__name__}{section.title()}View", (base,), {
            "__module__": __name__, "queryset": parent.objects.all(),
            "section": section, "tab": ViewTab(label=label),
        })
        register_model_view(parent, section)(view)
        urlpatterns.append(path(f"{ROUTES[parent_name]}/<int:pk>/{section}/", view.as_view(), name=f"{parent_name}_{section}"))
    if parent in (models.Certificate, models.CSR):
        from django.views.generic import RedirectView
        urlpatterns.append(path(f"{ROUTES[parent_name]}/<int:pk>/advanced/",
            RedirectView.as_view(pattern_name=f"plugins:netbox_certificates:{parent_name}_extensions"),
            name=f"{parent_name}_advanced"))
