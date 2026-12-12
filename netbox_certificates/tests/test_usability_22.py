from datetime import timedelta
from unittest.mock import patch
from django import forms
from django.contrib.auth import get_user_model
from django.test import TestCase, RequestFactory
from django.urls import reverse
from django.utils import timezone
from ..models import Certificate, PrivateKey, CSR, Service
from ..operational_models import AlertSettings
from ..activity import ServiceCheckRecord, RevocationCheckRecord, PrivateKeyAccessRecord
from ..dashboard import CertificateExpirationWidget
from ..operations_views import CATEGORIES


class UsabilityTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_superuser(username="usability-admin", password="test-only")
        self.client.force_login(self.user)

    def url(self, name, **kwargs):
        return reverse("plugins:netbox_certificates:" + name, kwargs=kwargs or None)

    def test_settings_cards_controls_and_no_network_or_audit_link(self):
        response = self.client.get(self.url("settings"))
        self.assertContains(response, 'class="nbcert-setting-card"', count=len(CATEGORIES))
        for category in CATEGORIES:
            response = self.client.get(self.url("settings_category", category=category))
            self.assertEqual(response.status_code, 200, category)
            self.assertNotContains(response, "Settings audit history")
            self.assertNotContains(response, "network_policy")
            self.assertNotContains(response, "Allowed CIDRs")
        response = self.client.get(self.url("settings_category", category="general"))
        field = response.context["form"].fields["csr_rsa_bits"]
        self.assertIsInstance(field, forms.TypedChoiceField)
        self.assertEqual({int(value) for value, label in field.choices}, {2048, 3072, 4096, 8192})
        response = self.client.post(self.url("settings_category", category="general"), {"csr_rsa_bits": "1234"})
        self.assertEqual(response.status_code, 200)
        self.assertFalse(AlertSettings.objects.exists())
        response = self.client.post(self.url("settings_category", category="general"), {"csr_rsa_bits": "4096", "vault_findings_per_page": 50, "vault_expiration_limit": 50})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(AlertSettings.objects.get(pk=1).csr_rsa_bits, 4096)

    def test_health_settings_save_choices_and_check_defaults(self):
        response = self.client.post(self.url("settings_category", category="health"), {
            "minimum_rsa_bits": "3072", "expiration_warning_days": 30, "monitoring_enabled": "on", "require_san": "on",
            "expiration": "on", "notify_expiration": "on", "chain": "on",
        })
        self.assertEqual(response.status_code, 302)
        settings = AlertSettings.objects.get(pk=1)
        self.assertEqual(settings.minimum_rsa_bits, 3072)
        self.assertTrue(settings.monitoring_defaults["expiration"])
        self.assertFalse(settings.monitoring_defaults["notify_chain"])
        response = self.client.get(self.url("settings_category", category="notifications"))
        for name in ("health_scan_interval_minutes", "alert_interval_minutes"):
            self.assertIsInstance(response.context["form"].fields[name], forms.TypedChoiceField)

    def test_requester_labels_preserve_relationship_identifiers(self):
        for model in (Certificate, PrivateKey, CSR, Service):
            self.assertEqual(model._meta.get_field("requested_contact").verbose_name, "Requester (Contact)")
            self.assertEqual(model._meta.get_field("requested_contact_group").verbose_name, "Requester (Contact Group)")
        response = self.client.get(self.url("service_add"))
        self.assertContains(response, "Requester (Contact)")
        self.assertNotContains(response, "Requested (Contact)")

    def test_expiration_widget_lists_all_upcoming_in_separate_rows(self):
        for i in range(12):
            Certificate.objects.create(name=f"Upcoming {i:02d}", fingerprint_sha256=f"{i:064x}", valid_to=timezone.now() + timedelta(days=10+i))
        request = RequestFactory().get("/")
        request.user = self.user
        with patch("netbox_certificates.dashboard.refresh_certificate_statuses"):
            html = CertificateExpirationWidget().render(request)
        self.assertIn("<table", html)
        self.assertEqual(html.count("border-bottom:"), 12)
        self.assertIn("Upcoming 11", html)

    def test_consolidated_activity_and_independent_pagination(self):
        ServiceCheckRecord.objects.bulk_create([ServiceCheckRecord(service_id=1, service_name=f"Service {i}", result="match") for i in range(51)])
        RevocationCheckRecord.objects.create(certificate_id=1, certificate_name="Revocation sample", method="ocsp", result="good")
        response = self.client.get(self.url("activity_checks"), {"service-page": 2, "per_page": 25}, follow=True)
        self.assertContains(response, "Service certificate checks")
        self.assertContains(response, "Revocation sample")
        sections = response.context["sections"]
        self.assertEqual(sections[0]["table"].page.number, 2)
        self.assertIn("service-page=1", sections[0]["previous_url"])
        self.assertEqual(sections[1]["table"].page.number, 1)
        response = self.client.get(self.url("activity_events"), follow=True)
        self.assertContains(response, "Alert deliveries")
        self.assertContains(response, "Private-key access")
        response = self.client.get(self.url("revocation_history"), {"object_id": 1})
        self.assertEqual(response.status_code, 302)
        self.assertIn("certificate_id=1", response.url)

    def test_activity_does_not_expose_unpermitted_records(self):
        ServiceCheckRecord.objects.create(service_id=1, service_name="Hidden service", result="match")
        PrivateKeyAccessRecord.objects.create(key_id=1, key_name="Hidden key", actor="hidden-actor", operation="download", result="success")
        user = get_user_model().objects.create_user(username="no-activity-access", password="test-only")
        self.client.force_login(user)
        for name in ("activity_checks", "activity_events"):
            response = self.client.get(self.url(name), follow=True)
            self.assertEqual(response.status_code, 200)
            for text in ("Hidden service", "Hidden key", "hidden-actor"):
                self.assertNotContains(response, text)
            self.assertContains(response, "You do not have permission")
