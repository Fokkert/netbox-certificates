from netbox.plugins import PluginConfig
from .version import __version__


class NetBoxCertificatesConfig(PluginConfig):
    name = "netbox_certificate_manager"
    verbose_name = "NetBox Certificates"
    description = "Certificate inventory, services, cryptographic relationships, health, alerts, and secure material management"
    version = __version__
    base_url = "certificates"
    min_version = "4.5.9"
    max_version = "4.7.6"
    required_settings = ["encryption_key"]
    middleware = ["netbox_certificate_manager.middleware.KeyAccessAuditMiddleware"]

    def ready(self):
        super().ready()
        from .services.events import register_events
        register_events()

        # 1.0 models are imported by netbox_certificate_manager.models during Django's
        # normal model-loading phase; ready() wires runtime integrations.
        from . import signals  # noqa: F401
        from . import relationship_signals  # noqa: F401
        from . import dashboard  # noqa: F401
        from . import jobs  # noqa: F401
        from .services import settings_audit  # noqa: F401
        from .group_types import register_group_validation
        register_group_validation()


config = NetBoxCertificatesConfig
