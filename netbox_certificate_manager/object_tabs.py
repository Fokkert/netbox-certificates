"""Native, paginated related inventory and permission-scoped metadata tabs."""
from django.contrib.contenttypes.models import ContentType
from django.db.models import Q
from django.urls import path
from netbox.views import generic
from utilities.views import ViewTab, register_model_view
from . import models, tables
from . import tables_v1
from .permissions import object_allowed

INVENTORY = {
    "certificate": (models.Certificate, tables.CertificateTable, "certificates"),
    "privatekey": (models.PrivateKey, tables.PrivateKeyTable, "private_keys"),
    "csr": (models.CSR, tables.CSRTable, "csrs"),
    "bundle": (models.Bundle, tables.BundleTable, "bundles"),
    "artifactgroup": (models.ArtifactGroup, tables.ArtifactGroupTable, "groups"),
    "service": (models.Service, tables_v1.ServiceTable, "services"),
}
ROUTES = {"certificate":"certificates", "privatekey":"private-keys", "csr":"csrs", "bundle":"bundles", "artifactgroup":"groups", "service":"services"}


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
    template_name = "netbox_certificate_manager/metadata_tab.html"
    section = "advanced"

    def get_extra_context(self,request,instance):
        if self.section == "monitoring":
            from .services.monitoring_settings import enabled, CHECKS
            data={name:{"monitoring":enabled(instance,name),"notifications":enabled(instance,name,notifications=True),"override":instance.monitoring_overrides.get(name,"inherit")} for name in sorted(CHECKS)}
        else:
            data=getattr(instance,"parsed_metadata",{})
        return {"data":data,"section":self.section}


class LinksView(generic.ObjectChildrenView):
    child_model = models.ObjectLink
    table = tables_v1.ObjectLinkTable
    actions = ()

    def get_extra_context(self, request, instance):
        return {"base_template":"generic/object.html"}

    def get_children(self,request,parent):
        ct=ContentType.objects.get_for_model(parent)
        links=models.ObjectLink.objects.restrict(request.user,"view").filter(Q(source_type=ct,source_object_id=parent.pk)|Q(target_type=ct,target_object_id=parent.pk)).select_related("source_type","target_type")
        visible=[link.pk for link in links if object_allowed(request.user,link.source) and object_allowed(request.user,link.target)]
        return links.filter(pk__in=visible)


class HealthView(RelatedView):
    child_model = models.HealthFinding
    table = tables_v1.HealthFindingTable

    def get_children(self, request, parent):
        return self.child_model.objects.restrict(request.user,"view").filter(
            object_type=ContentType.objects.get_for_model(parent),object_id=parent.pk)


urlpatterns=[]
for parent_name,(parent,_,_) in INVENTORY.items():
    if parent is not models.ArtifactGroup:
        view=type(f"{parent.__name__}HealthView",(HealthView,),{"__module__":__name__,"queryset":parent.objects.all(),
            "tab":ViewTab(label="Health",permission="netbox_certificate_manager.view_healthfinding")})
        register_model_view(parent,"health")(view)
        urlpatterns.append(path(f"{ROUTES[parent_name]}/<int:pk>/health/",view.as_view(),name=f"{parent_name}_health"))
    for child_name,(child,table,relation) in INVENTORY.items():
        if parent is child:
            continue
        name=f"{parent.__name__}{child.__name__}RelatedView"
        view=type(name,(RelatedView,),{"__module__":__name__,"queryset":parent.objects.all(),"child_model":child,"table":table,"relation":relation,
            "tab":ViewTab(label=str(child._meta.verbose_name_plural).title(),permission=f"netbox_certificate_manager.view_{child_name}")})
        register_model_view(parent,relation)(view)
        urlpatterns.append(path(f"{ROUTES[parent_name]}/<int:pk>/{relation}/",view.as_view(),name=f"{parent_name}_{relation}"))
    view=type(f"{parent.__name__}LinksView",(LinksView,),{"__module__":__name__,"queryset":parent.objects.all(),"tab":ViewTab(label="Object Links",permission="netbox_certificate_manager.view_objectlink")})
    register_model_view(parent,"links")(view)
    urlpatterns.append(path(f"{ROUTES[parent_name]}/<int:pk>/links/",view.as_view(),name=f"{parent_name}_links"))
    for section in ("advanced","monitoring"):
        if section == "advanced" and parent not in (models.Certificate,models.CSR):
            continue
        if section == "monitoring" and not hasattr(parent,"monitoring_overrides"):
            continue
        view=type(f"{parent.__name__}{section.title()}View",(MetadataView,),{"__module__":__name__,"queryset":parent.objects.all(),"section":section,"tab":ViewTab(label="Advanced Extensions" if section=="advanced" else "Monitoring & Alerts")})
        register_model_view(parent,section)(view)
        urlpatterns.append(path(f"{ROUTES[parent_name]}/<int:pk>/{section}/",view.as_view(),name=f"{parent_name}_{section}"))
