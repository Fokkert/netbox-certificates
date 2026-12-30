"""Permission and monitoring regressions. Run with NetBox's manage.py test."""
from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.contrib.contenttypes.models import ContentType
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone
from users.models import ObjectPermission

from netbox_certificates.models import Bundle, Certificate, PrivateKey
from netbox_certificates.operational_models import AlertChannel, AlertRule, AlertSettings, HealthFinding
from netbox_certificates.services.alerts import dispatch_alerts
from netbox_certificates.services.encryption import encrypt_private_key
from netbox_certificates.services.expiry import validity_progress
from netbox_certificates.services.health import refresh_health_findings


class PluginAccessTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user(username="certificate-reader")
        self.client.force_login(self.user)

    def grant(self, model, *actions, **constraints):
        permission = ObjectPermission.objects.create(
            name=f"{model.__name__} {' '.join(actions)}",
            actions=list(actions), constraints=constraints or None,
        )
        permission.users.add(self.user)
        permission.object_types.add(ContentType.objects.get_for_model(model))

    def test_base_access_is_independent_of_certificate_view(self):
        self.grant(Certificate, "view")
        for name in ("dashboard", "import_objects", "certificate_list", "logs"):
            response = self.client.get(reverse(f"plugins:netbox_certificates:{name}"))
            self.assertEqual(response.status_code, 403)
        self.assertEqual(self.client.get(reverse("plugins-api:netbox_certificates-api:activity")).status_code, 403)
        self.grant(Certificate, "view_plugin")
        self.assertEqual(self.client.get(reverse("plugins:netbox_certificates:dashboard")).status_code, 200)
        self.assertEqual(self.client.get(reverse("plugins:netbox_certificates:import_objects")).status_code, 403)

    def test_key_scope_applies_to_direct_and_bundle_exports(self):
        self.grant(Certificate, "view_plugin")
        self.grant(PrivateKey, "view")
        self.grant(Bundle, "view", "export", "export_pfx")
        key = PrivateKey.objects.create(name="first", public_key_fingerprint="a" * 64,
                                        encrypted_material=encrypt_private_key(b"sample"))
        other = PrivateKey.objects.create(name="second", public_key_fingerprint="b" * 64,
                                          encrypted_material=encrypt_private_key(b"other"))
        self.grant(PrivateKey, "download", pk=key.pk)
        for obj, status in ((key, 200), (other, 404)):
            url = reverse("plugins:netbox_certificates:download", args=("privatekey", obj.pk))
            self.assertEqual(self.client.get(url).status_code, status)
        bundle = Bundle.objects.create(name="restricted", private_key=other)
        url = reverse("plugins:netbox_certificates:bundle_export", args=(bundle.pk,))
        for pfx in (False, True):
            response = self.client.post(url, {"archive_format": "zip", "export_pfx": pfx})
            self.assertEqual(response.status_code, 403)
        url = reverse("plugins:netbox_certificates:inventory_export")
        self.assertEqual(self.client.post(url, {"types": ["bundle"]}).status_code, 403)


class MonitoringTests(TestCase):
    def test_validity_is_bounded(self):
        now = timezone.now()
        cert = Certificate(valid_from=now - timedelta(days=5), valid_to=now + timedelta(days=5))
        for offset, percent in ((-6, 100), (0, 50), (5, 0), (7, 0)):
            self.assertEqual(validity_progress(cert, now + timedelta(days=offset))["percent"], percent)
        cert.valid_from = cert.valid_to
        self.assertIsNone(validity_progress(cert)["percent"])

    @patch("netbox_certificates.services.mattermost.send")
    def test_scan_and_recovery_scope(self, send):
        settings, _ = AlertSettings.objects.update_or_create(pk=1, defaults={"extended_checks": False})
        now = timezone.now()
        cert = Certificate.objects.create(name="leaf", valid_from=now - timedelta(days=10),
                                          valid_to=now + timedelta(days=10), fingerprint_sha256="a" * 64)
        Bundle.objects.create(name="partial", certificate=cert)
        refresh_health_findings()
        self.assertEqual(HealthFinding.objects.get().code, "CERT_EXPIRING")
        channel = AlertChannel.objects.create(name="first", channel_type="mattermost")
        rule = AlertRule.objects.create(name="expiry", finding_codes=["CERT_EXPIRING"],
                                        notify_on_recovery=True, repeat_minutes=0)
        rule.channels.add(channel)
        self.assertEqual(dispatch_alerts()["delivered"], 1)
        rule.channels.add(AlertChannel.objects.create(name="later", channel_type="mattermost"))
        cert.valid_to = now + timedelta(days=90)
        cert.save()
        settings.extended_checks = True
        settings.save()
        refresh_health_findings()
        self.assertTrue(HealthFinding.objects.filter(code="BUNDLE_INCOMPLETE").exists())
        self.assertEqual(dispatch_alerts()["delivered"], 1)
        self.assertEqual(send.call_args.args[0], channel)
        self.assertEqual(dispatch_alerts()["delivered"], 0)
