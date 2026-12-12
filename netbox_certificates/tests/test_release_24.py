"""NetBox 4.7.6 regression tests for inventory actions and real SMTP sessions."""
import errno
import ipaddress
import smtplib
import socket
import socketserver
import ssl
import threading
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import contextmanager
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from .. import config, models
from ..forms import BundleForm, CertificateForm, CSRForm, PrivateKeyForm
from ..object_tabs import OBJECT_CHECKS
from ..operational_forms import ServiceForm
from ..operational_models import AlertChannel, AlertEvent
from ..services.alerts import send_test_channel
from ..services.delivery_errors import diagnostic
from ..services.encryption import encrypt_text
from ..services.network import connect
from ..services.unified_import import UploadItem, import_objects
from .test_independent_plugin import fixtures


def url(route, **kwargs):
    return reverse("plugins:netbox_certificates:" + route, kwargs=kwargs or None)


class InventoryTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = get_user_model().objects.create_superuser(username="admin24", password="test-only")
        _, _, _, key, certs = fixtures()
        csr = (x509.CertificateSigningRequestBuilder().subject_name(certs[0].subject)
               .add_extension(x509.SubjectAlternativeName([
                   x509.DNSName("mail.example.test"), x509.IPAddress(ipaddress.ip_address("192.0.2.1"))
               ]), critical=False)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
               .sign(key, hashes.SHA256()))
        contents = b"\n".join([
            certs[0].public_bytes(serialization.Encoding.PEM), csr.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
        ])
        import_objects(uploads=[UploadItem("test.pem", contents)], allowed_kinds={"certificate", "private_key", "csr"},
                       user=cls.user, import_chain=True)
        models.CertificateAuthority.objects.create(name="Test authority")
        models.CertificateTemplate.objects.create(name="Test template")
        models.Service.objects.create(name="Test service")

    def setUp(self):
        self.client.force_login(self.user)

    def test_metadata_script_scoped_to_our_plugin(self):
        response = self.client.get(reverse("core:plugin", kwargs={"name": config.name}))
        for text in ("PeenGueen", "Apache-2.0", "https://github.com/Fokkert/netbox-certificates",
                     config.description_short, "plugin_details.js"):
            self.assertContains(response, text)
        self.assertNotEqual(config.description_short, config.description)
        self.assertNotContains(self.client.get(url("import_objects")), "plugin_details.js")

    def test_history_routes_and_download_actions(self):
        for model in (models.CertificateAuthority, models.CertificateTemplate, models.Certificate, models.CSR,
                      models.PrivateKey, models.Bundle, models.Service):
            obj = model.objects.first()
            self.assertIsNotNone(obj, model.__name__)
            name = model._meta.model_name
            for suffix in ("", "_journal", "_changelog"):
                with self.subTest(model=name, suffix=suffix):
                    response = self.client.get(url(name + suffix, pk=obj.pk))
                    self.assertEqual(response.status_code, 200)
                    if model in (models.Certificate, models.CSR, models.PrivateKey):
                        self.assertContains(response, url("download", kind=name, pk=obj.pk), count=1)
                    if model is models.Bundle:
                        self.assertContains(response, url("bundle_export", pk=obj.pk), count=1)

    def test_access_limited_to_visible_objects(self):
        from django.contrib.contenttypes.models import ContentType
        from users.models import ObjectPermission
        user = get_user_model().objects.create_user(username="key-viewer24")
        grant = ObjectPermission.objects.create(name="Key viewer", actions=["view"])
        grant.object_types.add(ContentType.objects.get_for_model(models.PrivateKey))
        user.object_permissions.add(grant)
        self.client.force_login(user)
        key = models.PrivateKey.objects.first()
        for suffix in ("", "_extensions", "_notifications"):
            response = self.client.get(url("privatekey" + suffix, pk=key.pk))
            self.assertEqual(response.status_code, 200)
            self.assertNotContains(response, url("download", kind="privatekey", pk=key.pk))
            self.assertNotContains(response, "mail.example.test")
            self.assertNotContains(response, 'name="notify_')
        self.assertEqual(self.client.post(url("privatekey_notifications", pk=key.pk), {"reset": "inherit"}).status_code, 403)

    def test_public_layout_and_structured_extensions(self):
        for model in (models.CSR, models.Certificate):
            obj = model.objects.first()
            html = self.client.get(obj.get_absolute_url()).content.decode()
            self.assertIn("nbcert-detail-grid", html)
            self.assertLess(html.index("No tags assigned"), html.index("Public PEM material"))
            self.assertNotIn("OID 2.5.29", html)
        csr = models.CSR.objects.first()
        response = self.client.get(url("csr_extensions", pk=csr.pk))
        for value in ("DNS name", "mail.example.test", "IP address", "192.0.2.1", "OID 2.5.29.17"):
            self.assertContains(response, value)
        digest = csr.parsed_metadata["extensions"][1]["value"]["digest"]["hex"]
        self.assertContains(response, digest, count=1)
        key = models.PrivateKey.objects.first()
        response = self.client.get(url("privatekey_extensions", pk=key.pk))
        self.assertContains(response, "mail.example.test")
        self.assertNotContains(response, "BEGIN PRIVATE KEY")
        with patch("netbox_certificates.object_tabs.action_queryset", side_effect=lambda model, user: model.objects.none()):
            response = self.client.get(url("privatekey_extensions", pk=key.pk))
            self.assertNotContains(response, "mail.example.test")
            self.assertContains(response, "No matching certificates")

    def test_overrides_only_on_dedicated_tabs(self):
        for form in (CertificateForm, CSRForm, PrivateKeyForm, BundleForm, ServiceForm):
            self.assertFalse({"monitoring_overrides", "notification_overrides"} & form().fields.keys())
            obj = form._meta.model.objects.first()
            name = obj._meta.model_name
            checks = OBJECT_CHECKS[name]
            monitoring = url(name + "_monitoring", pk=obj.pk)
            notifications = url(name + "_notifications", pk=obj.pk)
            with self.subTest(model=name):
                self.assertNotContains(self.client.get(monitoring), 'name="notify_')
                self.assertNotContains(self.client.get(notifications), 'name="monitor_')
                self.assertEqual(self.client.post(monitoring, {"monitor_" + c: "disabled" for c in checks}).status_code, 302)
                self.assertEqual(self.client.post(notifications, {"notify_" + c: "enabled" for c in checks}).status_code, 302)
                obj.refresh_from_db()
                self.assertEqual(obj.monitoring_overrides, dict.fromkeys(checks, "disabled"))
                self.assertEqual(obj.notification_overrides, dict.fromkeys(checks, "enabled"))
                self.client.post(monitoring, {"reset": "inherit"})
                obj.refresh_from_db()
                self.assertEqual(obj.monitoring_overrides, {})
                self.assertEqual(obj.notification_overrides, dict.fromkeys(checks, "enabled"))
                with patch("netbox_certificates.object_tabs.object_allowed", return_value=False):
                    self.assertEqual(self.client.post(notifications, {"reset": "inherit"}).status_code, 403)


class LocalMailServer(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(4)
        self.wfile.write(b"220 localhost test relay\r\n")
        while line := self.rfile.readline():
            command = line.split()[0].upper()
            if command == b"EHLO":
                reply = b"250-localhost\r\n250 AUTH PLAIN"
            elif command == b"AUTH":
                reply = b"535 5.7.8 credentials do-not-log"
            elif command == b"RCPT" and self.server.reject:
                reply = b"550 5.7.1 relay denied do-not-log"
            elif command == b"DATA":
                self.wfile.write(b"354 end with dot\r\n")
                for line in self.rfile:
                    if line == b".\r\n":
                        break
                reply = b"250 message accepted"
            elif command == b"QUIT":
                self.wfile.write(b"221 bye\r\n")
                return
            else:
                reply = b"250 OK"
            self.wfile.write(reply + b"\r\n")


@contextmanager
def mail_server(reject=False):
    with socketserver.TCPServer(("127.0.0.1", 0), LocalMailServer) as server:
        server.reject = reject
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .03}, daemon=True)
        worker.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            worker.join()


class DeliveryTests(TestCase):
    def channel(self, port, **kwargs):
        return AlertChannel.objects.create(
            name="Local mail", channel_type="email", recipients=["receiver@example.test"],
            smtp_host="127.0.0.1", smtp_port=port, smtp_use_tls=False, smtp_use_ssl=False,
            from_email="sender@example.test", **kwargs,
        )

    def test_real_anonymous_delivery(self):
        with mail_server() as port:
            channel = self.channel(port)
            send_test_channel(channel)
            self.assertEqual(AlertEvent.objects.get(channel=channel).status, "delivered")

    def test_real_login_rejection(self):
        with mail_server() as port:
            channel = self.channel(port, smtp_username="user", smtp_password_encrypted=encrypt_text("secret-password"))
            with self.assertRaises(smtplib.SMTPAuthenticationError):
                send_test_channel(channel)
            error = AlertEvent.objects.get(channel=channel).error
            for text in ("SMTP 535", "5.7.8", f"127.0.0.1:{port}", "authentication"):
                self.assertIn(text, error)
            for text in ("do-not-log", "secret-password", "receiver@example.test"):
                self.assertNotIn(text, error)

    def test_real_relay_rejection_from_test_button(self):
        self.client.force_login(get_user_model().objects.create_superuser(username="relay24", password="test-only"))
        with mail_server(reject=True) as port:
            channel = self.channel(port)
            response = self.client.post(url("alertchannel_test", pk=channel.pk), follow=True)
            self.assertContains(response, "SMTP 550")
            error = AlertEvent.objects.get(channel=channel).error
            self.assertIn("5.7.1", error)
            self.assertIn("recipient validation", error)
            self.assertNotIn("do-not-log", error)
            self.assertNotIn("receiver@example.test", error)

    def test_real_connection_refusal(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            channel = self.channel(sock.getsockname()[1])
            with self.assertRaises(ConnectionRefusedError):
                send_test_channel(channel)
        error = AlertEvent.objects.get(channel=channel).error
        self.assertIn("ECONNREFUSED", error)
        self.assertIn("TCP connection", error)

    def test_real_starttls_unavailable(self):
        with mail_server() as port:
            channel = self.channel(port)
            channel.smtp_use_tls = True
            with self.assertRaises(smtplib.SMTPNotSupportedError):
                send_test_channel(channel)
            self.assertIn("STARTTLS negotiation", AlertEvent.objects.get(channel=channel).error)

    def test_untrusted_implicit_tls_rejected_and_logged(self):
        _, key, cert, _, _ = fixtures()
        with TemporaryDirectory() as directory:
            pem = Path(directory) / "local.pem"
            pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()) + cert.public_bytes(serialization.Encoding.PEM))
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(str(pem))
            with socketserver.TCPServer(("127.0.0.1", 0), LocalMailServer) as server:
                server.socket = context.wrap_socket(server.socket, server_side=True)
                server.timeout = 5
                worker = threading.Thread(target=server.handle_request, daemon=True)
                worker.start()
                channel = self.channel(server.server_address[1])
                channel.smtp_use_ssl = True
                channel.smtp_verify_tls = True
                try:
                    with self.assertRaises(ssl.SSLCertVerificationError):
                        send_test_channel(channel)
                    error = AlertEvent.objects.get(channel=channel).error
                    self.assertIn("X.509", error)
                    self.assertIn("implicit TLS connection", error)
                finally:
                    worker.join(timeout=6)

    def test_wrapped_dns_tls_and_route_errors(self):
        tls = ssl.SSLCertVerificationError()
        tls.verify_code = 62
        for err, expected in ((tls, "Hostname mismatch"), (socket.gaierror(socket.EAI_NONAME, "secret"), "EAI_NONAME"),
                              (OSError(errno.ENETUNREACH, "secret"), "ENETUNREACH")):
            exc = RuntimeError("secret")
            exc.__cause__ = err
            self.assertIn(expected, diagnostic(exc))
            self.assertNotIn("secret", diagnostic(exc))

    def test_multiple_validated_addresses(self):
        with patch("netbox_certificates.services.network.addresses", return_value=["::1", "127.0.0.1"]), \
                patch("socket.create_connection", side_effect=[ConnectionRefusedError(), socket.socket()]) as dial:
            with connect("localhost", 25):
                self.assertEqual(dial.call_count, 2)
                self.assertEqual(dial.call_args.args[0], ("127.0.0.1", 25))
