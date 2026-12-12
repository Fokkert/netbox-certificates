from functools import wraps
import ssl
import smtplib
from .network import connect

from django.core.mail.backends.smtp import EmailBackend
from django.utils.functional import cached_property


def stage(name):
    """Mark the failed SMTP operation while preserving the original exception for retries."""
    def decorate(method):
        @wraps(method)
        def run(*args, **kwargs):
            try:
                return method(*args, **kwargs)
            except Exception as exc:
                if not hasattr(exc, "smtp_stage"):
                    exc.smtp_stage = name
                raise
        return run
    return decorate


class SMTPStages:
    connect = stage("server greeting")(smtplib.SMTP.connect)
    starttls = stage("STARTTLS negotiation")(smtplib.SMTP.starttls)
    login = stage("authentication")(smtplib.SMTP.login)
    sendmail = stage("message submission")(smtplib.SMTP.sendmail)


class SafeSMTP(SMTPStages, smtplib.SMTP):
    @stage("TCP connection")
    def _get_socket(self, host, port, timeout):
        return connect(host, port, timeout=timeout)


class SafeSMTPSSL(SMTPStages, smtplib.SMTP_SSL):
    @stage("implicit TLS connection")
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
