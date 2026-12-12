from netbox.plugins import PluginConfig
from .version import __version__


class NetBoxCertificatesConfig(PluginConfig):
    name = "netbox_certificates"
    verbose_name = "NetBox Certificates"
    description = "SSL/TLS certificate inventory and expiry monitoring for NetBox"
    author = "PeenGueen"
    homepage_url = "https://github.com/Fokkert/netbox-certificates"
    license_type = "Apache-2.0"
    description_short = (
        "Connect certificates, signing requests and keys to the services that use them. "
        "Check live endpoints, investigate certificate issues and notify the people responsible for renewal."
    )
    version = __version__
    base_url = "certificates"
    min_version = "4.5.9"
    max_version = "4.7.6"
    required_settings = ["encryption_key"]
    middleware = ["netbox_certificates.middleware.KeyAccessAuditMiddleware"]

    @classmethod
    def validate(cls, user_config, netbox_version):
        from django.core.exceptions import ImproperlyConfigured
        super().validate(user_config, netbox_version)
        if set(user_config) - {"encryption_key"}:
            raise ImproperlyConfigured("NetBox Certificates accepts only encryption_key in PLUGINS_CONFIG. Move operational settings to SSL Certificates > Settings.")

    def ready(self):
        super().ready()
        from . import checks  # noqa: F401
        from .services.events import register_events
        register_events()

        # 1.0 models are imported by netbox_certificates.models during Django's
        # normal model-loading phase; ready() wires runtime integrations.
        from . import signals  # noqa: F401
        from . import relationship_signals  # noqa: F401
        from . import dashboard  # noqa: F401
        from . import jobs  # noqa: F401
        from .services import settings_audit  # noqa: F401
        from .group_types import register_group_validation
        register_group_validation()


config = NetBoxCertificatesConfig
