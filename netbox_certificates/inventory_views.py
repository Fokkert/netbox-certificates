"""Native inventory views for logical authorities and CSR templates."""
from .empty_exports import EmptyListExportMixin
from .labels import AcronymFormMixin, AcronymTableMixin
from .table_fields import complete_columns
import django_tables2 as tables
from netbox.tables import NetBoxTable
from netbox.forms import PrimaryModelForm
from netbox.filtersets import NetBoxModelFilterSet
from netbox.views import generic
from utilities.forms.rendering import FieldSet
from utilities.views import register_model_view, ViewTab
from netbox.views.generic import ObjectChangeLogView, ObjectJournalView
from .models import CertificateAuthority, CertificateTemplate, Certificate, CSR
from .tables import CertificateTable, CSRTable
from .operational_views import V1ObjectView

class CertificateAuthorityForm(AcronymFormMixin, PrimaryModelForm):
    fieldsets = (FieldSet(*('name', 'authority_type', 'status', 'organization', 'issuer_dn', 'website', 'enrollment_url', 'management_url', 'crl_urls', 'ocsp_urls', 'tenant', 'owner', 'description', 'comments', 'tags'), name="Certificate authority"),)
    class Meta:
        model = CertificateAuthority
        fields = ('name', 'authority_type', 'status', 'organization', 'issuer_dn', 'website', 'enrollment_url', 'management_url', 'crl_urls', 'ocsp_urls', 'tenant', 'owner', 'description', 'comments', 'tags')

class CertificateAuthorityTable(AcronymTableMixin, NetBoxTable):
    name = tables.Column(linkify=True)
    class Meta(NetBoxTable.Meta):
        model = CertificateAuthority
        fields = ("pk",) + ('name', 'authority_type', 'status', 'organization', 'description') + ("actions",)
        default_columns = ('name', 'authority_type', 'status', 'organization', 'description')

class CertificateAuthorityFilterSet(NetBoxModelFilterSet):
    class Meta:
        model = CertificateAuthority
        fields = ("id", "name")
    def search(self, queryset, name, value):
        return queryset.filter(name__icontains=value)

class CertificateAuthorityListView(EmptyListExportMixin, generic.ObjectListView):
    queryset = CertificateAuthority.objects.all()
    table = CertificateAuthorityTable
    filterset = CertificateAuthorityFilterSet

@register_model_view(CertificateAuthority)
class CertificateAuthorityView(V1ObjectView):
    queryset = CertificateAuthority.objects.all()
    detail_fields = ('name', 'authority_type', 'status', 'organization', 'issuer_dn', 'website', 'enrollment_url', 'management_url', 'crl_urls', 'ocsp_urls', 'tenant', 'owner', 'description', 'comments')

class CertificateAuthorityEditView(generic.ObjectEditView):
    queryset = CertificateAuthority.objects.all()
    form = CertificateAuthorityForm

class CertificateAuthorityDeleteView(generic.ObjectDeleteView):
    queryset = CertificateAuthority.objects.all()

class CertificateAuthorityChangelogView(ObjectChangeLogView):
    queryset = CertificateAuthority.objects.all()

class CertificateAuthorityJournalView(ObjectJournalView):
    queryset = CertificateAuthority.objects.all()

class CertificateTemplateForm(AcronymFormMixin, PrimaryModelForm):
    fieldsets = (FieldSet(*('name', 'defaults', 'preferred_authority', 'owner', 'description', 'comments', 'tags'), name="Certificate template"),)
    class Meta:
        model = CertificateTemplate
        fields = ('name', 'defaults', 'preferred_authority', 'owner', 'description', 'comments', 'tags')

class CertificateTemplateTable(AcronymTableMixin, NetBoxTable):
    name = tables.Column(linkify=True)
    class Meta(NetBoxTable.Meta):
        model = CertificateTemplate
        fields = ("pk",) + ('name', 'preferred_authority', 'description') + ("actions",)
        default_columns = ('name', 'preferred_authority', 'description')

class CertificateTemplateFilterSet(NetBoxModelFilterSet):
    class Meta:
        model = CertificateTemplate
        fields = ("id", "name")
    def search(self, queryset, name, value):
        return queryset.filter(name__icontains=value)

class CertificateTemplateListView(EmptyListExportMixin, generic.ObjectListView):
    queryset = CertificateTemplate.objects.all()
    table = CertificateTemplateTable
    filterset = CertificateTemplateFilterSet

@register_model_view(CertificateTemplate)
class CertificateTemplateView(V1ObjectView):
    queryset = CertificateTemplate.objects.all()
    detail_fields = ('name', 'defaults', 'preferred_authority', 'owner', 'description', 'comments')

class CertificateTemplateEditView(generic.ObjectEditView):
    queryset = CertificateTemplate.objects.all()
    form = CertificateTemplateForm

class CertificateTemplateDeleteView(generic.ObjectDeleteView):
    queryset = CertificateTemplate.objects.all()

class CertificateTemplateChangelogView(ObjectChangeLogView):
    queryset = CertificateTemplate.objects.all()

class CertificateTemplateJournalView(ObjectJournalView):
    queryset = CertificateTemplate.objects.all()

@register_model_view(CertificateAuthority, "certificates")
class AuthorityCertificatesView(generic.ObjectChildrenView):
    tab = ViewTab(label="Certificates", permission="netbox_certificates.view_certificate")
    queryset = CertificateAuthority.objects.all()
    child_model = Certificate
    table = CertificateTable
    actions = ()
    def get_extra_context(self, request, instance):
        return {"base_template": "netbox_certificates/object_subpage.html"}

    def get_children(self, request, parent):
        return parent.certificates.restrict(request.user, "view")

@register_model_view(CertificateTemplate, "csrs")
class TemplateCSRsView(generic.ObjectChildrenView):
    tab = ViewTab(label="Associated CSRs", permission="netbox_certificates.view_csr")
    queryset = CertificateTemplate.objects.all()
    child_model = CSR
    table = CSRTable
    actions = ()
    def get_extra_context(self, request, instance):
        return {"base_template": "netbox_certificates/object_subpage.html"}

    def get_children(self, request, parent):
        return parent.csrs.restrict(request.user, "view")

complete_columns(CertificateAuthorityTable)
complete_columns(CertificateTemplateTable)
