import ssl
import smtplib
from .network import connect

from django.core.mail.backends.smtp import EmailBackend
from django.utils.functional import cached_property


class SafeSMTP(smtplib.SMTP):
    def _get_socket(self, host, port, timeout):
        return connect(host, port, timeout=timeout)

class SafeSMTPSSL(smtplib.SMTP_SSL):
    def _get_socket(self, host, port, timeout):
        sock = connect(host, port, timeout=timeout)
        return self.context.wrap_socket(sock, server_hostname=host)

class ConfigurableTLSBackend(EmailBackend):
    @property
    def connection_class(self):
        return SafeSMTPSSL if self.use_ssl else SafeSMTP
    def __init__(self, *args, verify_tls=True, **kwargs):
        self.verify_tls = verify_tls
        super().__init__(*args, **kwargs)

    @cached_property
    def ssl_context(self):
        if self.verify_tls:
            return super().ssl_context
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
