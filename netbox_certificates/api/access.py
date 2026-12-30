"""Apply the base permission after token authentication, including custom actions."""
from netbox.api.viewsets import NetBoxModelViewSet
from rest_framework.routers import APIRootView
from rest_framework.views import APIView

from ..permissions import can_access_plugin


class PluginAccessMixin:
    def check_permissions(self, request):
        if not can_access_plugin(request.user):
            self.permission_denied(request)
        super().check_permissions(request)


class PluginAPIView(PluginAccessMixin, APIView):
    pass


class PluginViewSet(PluginAccessMixin, NetBoxModelViewSet):
    pass


class PluginRootView(PluginAccessMixin, APIRootView):
    pass
