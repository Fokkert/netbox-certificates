from .base_serializers import VisibleRelationshipsMixin
from netbox.api.serializers import NetBoxModelSerializer
from .access import PluginViewSet
from rest_framework import serializers
from ..models import CertificateAuthority, CertificateTemplate
from ..inventory_views import CertificateAuthorityFilterSet, CertificateTemplateFilterSet

class CertificateAuthoritySerializer(VisibleRelationshipsMixin, NetBoxModelSerializer):
    url = serializers.HyperlinkedIdentityField(view_name="plugins-api:netbox_certificates-api:certificateauthority-detail")
    class Meta:
        model = CertificateAuthority
        fields = ("id", "url", "display", "custom_fields", "created", "last_updated") + ('name', 'authority_type', 'status', 'organization', 'issuer_dn', 'website', 'enrollment_url', 'management_url', 'crl_urls', 'ocsp_urls', 'tenant', 'owner', 'description', 'comments', 'tags')
        brief_fields = ("id", "url", "display", "name")

class CertificateAuthorityViewSet(PluginViewSet):
    background_enabled = False
    queryset = CertificateAuthority.objects.all()
    serializer_class = CertificateAuthoritySerializer
    filterset_class = CertificateAuthorityFilterSet

class CertificateTemplateSerializer(VisibleRelationshipsMixin, NetBoxModelSerializer):
    url = serializers.HyperlinkedIdentityField(view_name="plugins-api:netbox_certificates-api:certificatetemplate-detail")
    class Meta:
        model = CertificateTemplate
        fields = ("id", "url", "display", "custom_fields", "created", "last_updated") + ('name', 'defaults', 'preferred_authority', 'owner', 'description', 'comments', 'tags')
        brief_fields = ("id", "url", "display", "name")

class CertificateTemplateViewSet(PluginViewSet):
    background_enabled = False
    queryset = CertificateTemplate.objects.all()
    serializer_class = CertificateTemplateSerializer
    filterset_class = CertificateTemplateFilterSet
