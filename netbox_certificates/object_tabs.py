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
from .permissions import object_allowed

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
        return {"base_template":"generic/object.html"}


class MetadataView(generic.ObjectView):
    template_name = "netbox_certificates/metadata_tab.html"
    section = "advanced"

    def get(self, request, **kwargs):
        if self.section == "advanced":
            return redirect(self.get_object(**kwargs).get_absolute_url())
        return super().get(request, **kwargs)

    def monitoring_form(self, instance, data=None):
        from .model_mixins import OVERRIDES
        applicable={"certificate":("expiration","chain","cryptography","compliance","key_reuse","crl","ocsp"),
                    "privatekey":("cryptography","key_reuse"),"csr":("cryptography","compliance","key_reuse"),
                    "service":("service",),"bundle":("bundle","chain",)}.get(instance._meta.model_name,())
        fields={}
        for check in applicable:
            for kind,values in (("monitor",instance.monitoring_overrides),("notify",instance.notification_overrides)):
                fields[f"{kind}_{check}"]=forms.ChoiceField(choices=OVERRIDES,
                    initial=values.get(check,"inherit"),label=f"{check.title()} {kind}")
        return type("MonitoringForm",(forms.Form,),fields)(data), applicable

    def post(self, request, **kwargs):
        instance=self.get_object(**kwargs)
        if self.section != "monitoring" or not object_allowed(request.user,instance,"change"):
            raise PermissionDenied
        form,checks=self.monitoring_form(instance,request.POST)
        if request.POST.get("reset") == "inherit" or form.is_valid():
            instance.snapshot()
            for kind,field in (("monitor","monitoring_overrides"),("notify","notification_overrides")):
                values=dict(getattr(instance,field))
                for check in checks:
                    value="inherit" if request.POST.get("reset") == "inherit" else form.cleaned_data[f"{kind}_{check}"]
                    if value == "inherit":
                        values.pop(check,None)
                    else:
                        values[check]=value
                setattr(instance,field,values)
            instance.full_clean()
            instance.save()
            messages.success(request,"Monitoring preferences saved.")
        else:
            messages.error(request,"Select Inherit, Enabled, or Disabled for each check.")
        return redirect(request.path)

    def get_extra_context(self,request,instance):
        if self.section == "monitoring":
            from .services.monitoring_settings import enabled
            from .operational_models import AlertSettings
            form,checks=self.monitoring_form(instance)
            config=AlertSettings.objects.filter(pk=1).first() or AlertSettings()
            rows=[{"name":name.upper() if name in ("crl","ocsp") else name.replace("_"," ").title(),
                   "global_monitor":config.monitoring_defaults.get(name,name not in ("crl","ocsp")),
                   "global_notify":config.monitoring_defaults.get("notify_"+name,name not in ("crl","ocsp")),
                   "monitor_field":form[f"monitor_{name}"],"notify_field":form[f"notify_{name}"],
                   "monitoring":enabled(instance,name),"notifications":enabled(instance,name,notifications=True)} for name in checks]
            context = {"section":self.section,"monitoring_rows":rows,
                    "can_change":object_allowed(request.user,instance,"change")}
            if isinstance(instance, models.Certificate):
                from datetime import timedelta
                context.update(is_certificate=True,
                    can_check_revocation=object_allowed(request.user,instance,"check_revocation") and any(enabled(instance, method) for method in ("crl", "ocsp")),
                    revocation_urls={method:instance.parsed_metadata.get(method+"_urls",[]) for method in ("crl","ocsp")},
                    next_revocation_check=instance.revocation_checked_at + timedelta(hours=config.revocation_interval_hours) if instance.revocation_checked_at else None)
            return context
        else:
            data=getattr(instance,"parsed_metadata",{})
        return {"data":data,"section":self.section}


class LinksView(generic.ObjectChildrenView):
    child_model = models.ObjectLink
    table = operational_tables.ObjectLinkTable
    actions = ()
    template_name = "netbox_certificates/object_links_tab.html"

    def get_extra_context(self, request, instance):
        return {"base_template":"generic/object.html", "source_content_type":ContentType.objects.get_for_model(instance)}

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


urlpatterns=[]
for parent_name,(parent,_,_) in INVENTORY.items():
    urlpatterns.append(path(f"{ROUTES[parent_name]}/<int:pk>/journal/",
        generic.ObjectJournalView.as_view(base_template="generic/object.html"),
        {"model":parent},name=f"{parent_name}_journal"))
    if parent is models.Service:
        urlpatterns.append(path("services/<int:pk>/changelog/",
            generic.ObjectChangeLogView.as_view(base_template="generic/object.html"),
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
    for section in ("advanced","monitoring"):
        if section == "advanced" and parent not in (models.Certificate,models.CSR):
            continue
        if section == "monitoring" and not hasattr(parent,"monitoring_overrides"):
            continue
        view=type(f"{parent.__name__}{section.title()}View",(MetadataView,),{"__module__":__name__,"queryset":parent.objects.all(),"section":section,"tab":ViewTab(label="Advanced Extensions" if section=="advanced" else "Monitoring & Alerts")})
        if section != "advanced":
            register_model_view(parent,section)(view)
        urlpatterns.append(path(f"{ROUTES[parent_name]}/<int:pk>/{section}/",view.as_view(),name=f"{parent_name}_{section}"))
