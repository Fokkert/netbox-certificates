"""Regression tests for inventory details and settings."""
from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from netbox_certificates.models import Certificate, CSR, PrivateKey
from netbox_certificates.operational_models import AlertSettings, HealthFinding


class PageTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = get_user_model().objects.create_user(username="page-admin", is_superuser=True)
        cls.certificate = Certificate.objects.create(
            name="example.org", public_key_fingerprint="a" * 64, fingerprint_sha256="b" * 64,
            parsed_metadata={"extensions": [
                {"oid": "2.5.29.17", "value": [{"type": "DNSName", "value": f"host{i}.example.org"}
                                              for i in range(6)]},
                {"oid": "2.5.29.15", "critical": True, "value": {"digital_signature": True}},
            ]},
        )

    def setUp(self):
        self.client.force_login(self.admin)

    def test_finding_shows_link_and_handles_removed_target(self):
        finding = HealthFinding.objects.create(
            affected_object=self.certificate, code="CERT_EXPIRING", category="validity",
            severity="warning", summary="Expiring certificate", fingerprint="d" * 64,
        )
        pk = self.certificate.pk
        for url in (finding.get_absolute_url(), reverse("plugins:netbox_certificates:healthfinding_edit", args=[finding.pk])):
            page = self.client.get(url)
            self.assertContains(page, "Affected Object")
            self.assertContains(page, f'href="{self.certificate.get_absolute_url()}"')
            self.assertContains(page, f"Certificate #{pk}")
        self.certificate.delete()
        page = self.client.get(finding.get_absolute_url())
        self.assertContains(page, f"Certificate #{pk} (unavailable)")

    def test_key_extensions_share_one_table(self):
        key = PrivateKey.objects.create(name="key", public_key_fingerprint="a" * 64, encrypted_material=b"sample")
        csr = CSR.objects.create(name="request", public_key_fingerprint="a" * 64,
                                 fingerprint_sha256="c" * 64, parsed_metadata={"extensions": [
                                     {"oid": "1.2.3.4", "value": "<untrusted>"},
                                 ]})
        page = self.client.get(reverse("plugins:netbox_certificates:privatekey_extensions", args=[key.pk]))
        content = page.content.decode().split('aria-label="X.509 extensions"', 1)[1].split("</table>", 1)[0]
        self.assertNotIn("<table", content)
        for text in (self.certificate.get_absolute_url(), csr.get_absolute_url(), "3 more values",
                     "host5.example.org", "Critical", "2.5.29.15", "1.2.3.4", "&lt;untrusted&gt;"):
            self.assertIn(text, content)
        self.assertNotIn("<untrusted>", content)

    def test_settings_categories_and_history(self):
        self.assertRedirects(self.client.get(reverse("plugins:netbox_certificates:preferences")),
                             reverse("plugins:netbox_certificates:settings"))
        for name in ("settings", "settings_history", "alert_settings"):
            response = self.client.get(reverse(f"plugins:netbox_certificates:{name}"))
            self.assertEqual(response.status_code, 200)
        for category in ("general", "health", "revocation", "notifications"):
            page = self.client.get(reverse("plugins:netbox_certificates:settings_category", args=[category]))
            self.assertContains(page, "Save settings")
            self.assertContains(page, 'aria-current="page"')

    def test_settings_validation_and_independent_check_defaults(self):
        AlertSettings.objects.update_or_create(pk=1, defaults={"monitoring_defaults": {"crl": True},
                                                              "health_scan_interval_minutes": 60})
        url = reverse("plugins:netbox_certificates:settings_category", args=["health"])
        fields = {"monitoring_enabled": "on", "expiration_warning_days": 45, "minimum_rsa_bits": 3072,
                  "expiration": "on", "notify_expiration": "on", "max_validity_days": 0}
        page = self.client.post(url, fields)
        self.assertContains(page, "Validity must be between")
        self.assertEqual(AlertSettings.objects.get(pk=1).expiration_warning_days, 30)
        fields["max_validity_days"] = 365
        self.assertEqual(self.client.post(url, fields).status_code, 302)
        config = AlertSettings.objects.get(pk=1)
        self.assertEqual(config.expiration_warning_days, 45)
        self.assertTrue(config.monitoring_defaults["crl"])
        self.assertTrue(config.monitoring_defaults["notify_expiration"])
        self.assertFalse(config.monitoring_defaults["chain"])
        self.assertEqual(config.health_scan_interval_minutes, 60)
        self.client.force_login(get_user_model().objects.create_user(username="non-admin"))
        self.assertEqual(self.client.get(url).status_code, 403)
        self.assertEqual(self.client.post(url, fields).status_code, 403)
