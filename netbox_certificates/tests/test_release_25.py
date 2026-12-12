"""End-to-end conditions, object controls and import validation."""
import hashlib
import io
import json
import zipfile
from types import SimpleNamespace
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.serializers.json import DjangoJSONEncoder
from django.test import TestCase
from django.urls import reverse

from ..alert_settings import AlertSettingsForm
from ..api.alert_settings import AlertSettingsSerializer
from ..api.inventory_serializers import AlertRuleSerializer
from ..finding_catalog import selected_codes
from ..metadata_export import serialize_object
from ..models import Certificate, Service
from ..operational_forms import AlertChannelForm, AlertRuleForm
from ..operational_models import AlertChannel, AlertRule, AlertSettings
from ..services.alerts import _matches
from ..services.backup import BackupError
from ..services.encryption import encrypt_json, encrypt_text
from ..services.metadata_import import import_metadata
from ..services.unified_import import UnifiedImportError, UploadItem, parse_uploads
from ..version import __version__


def route(name, *args):
    return reverse("plugins:netbox_certificates:" + name, args=args)


def make_archive(files, version=__version__, corrupt=False):
    manifest = {
        "format": "netbox-certificates-export-manifest", "manifest_version": 1,
        "plugin_version": version,
        "files": [{"path": key, "sha256": hashlib.sha256(value).hexdigest()} for key, value in files.items()],
    }
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for key, value in files.items():
            archive.writestr(key, value + (b" " if corrupt else b""))
        archive.writestr("manifest.json", json.dumps(manifest))
    return output.getvalue()


class ReleaseTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = get_user_model().objects.create_superuser(username="admin25", password="test-only")
        cls.channel = AlertChannel.objects.create(name="Test relay", channel_type="email", enabled=True,
            smtp_host="mail.example.test", recipients=["recipient@example.test"], from_email="sender@example.test")

    def setUp(self):
        self.client.force_login(self.user)

    def test_default_trigger_and_settings(self):
        self.assertEqual(AlertSettings().expiration_warning_days, 30)
        self.assertEqual((Certificate().alert_trigger, Certificate().trigger_unit), (30, "day"))
        self.assertEqual(AlertSettingsForm().fields["finding_codes"].initial, ["CERT_EXPIRING", "CERT_EXPIRED"])

    def test_expiration_summary_honors_configured_window(self):
        from datetime import timedelta
        from django.utils import timezone
        from ..services.expiry import expiry_state
        now = timezone.now()
        cert = Certificate(valid_to=now + timedelta(days=30, seconds=1))
        self.assertEqual(expiry_state(cert, now)["level"], "healthy")
        self.assertEqual(expiry_state(cert, now, warning_days=60)["level"], "warning")
        cert.valid_to = now
        self.assertEqual(expiry_state(cert, now)["level"], "expired")

    def test_exact_condition_and_auto_name(self):
        form = AlertRuleForm({"finding_codes": ["BUNDLE_INCOMPLETE"], "enabled": "on", "channels": [self.channel.pk],
                              "statuses": ["active"], "repeat_minutes": 0, "cooldown_minutes": 60})
        self.assertTrue(form.is_valid(), form.errors)
        rule = form.save()
        self.assertEqual(rule.name, "Partial Bundle")
        finding = SimpleNamespace(code="BUNDLE_INCOMPLETE", category="relationship", affected_object=SimpleNamespace(_meta=SimpleNamespace(model_name="bundle")),
                                  severity="warning", status="active", evidence={})
        self.assertTrue(_matches(rule, finding))
        finding.code = "BUNDLE_PUBLIC_KEY_MISMATCH"
        self.assertFalse(_matches(rule, finding))
        self.assertContains(self.client.get(rule.get_absolute_url()), "Partial Bundle")
        self.assertContains(self.client.get(route("alertrule_list")), "Triggers")

    def test_channel_controls_and_journal(self):
        for kind, obj in (("alertchannel", self.channel), ("alertrule", AlertRule.objects.create(name="Lab"))):
            for suffix in ("", "_journal"):
                response = self.client.get(route(kind + suffix, obj.pk))
                self.assertContains(response, route(kind + "_test", obj.pk), count=1)
                self.assertContains(response, route(kind + "_edit", obj.pk))
                self.assertContains(response, route(kind + "_delete", obj.pk))
        with patch("netbox_certificates.template_content.object_allowed", return_value=False):
            response = self.client.get(route("alertchannel_journal", self.channel.pk))
            self.assertNotContains(response, route("alertchannel_test", self.channel.pk))

    def test_controls_on_related_and_history_pages(self):
        cert = Certificate.objects.create(name="Lab", fingerprint_sha256="4"*64)
        for tab in ("", "_journal", "_changelog", "_links", "_health", "_extensions", "_notifications"):
            response = self.client.get(route("certificate" + tab, cert.pk))
            with self.subTest(tab=tab):
                self.assertContains(response, route("certificate_edit", cert.pk))
                self.assertContains(response, route("certificate_delete", cert.pk))
                self.assertContains(response, "Link object", count=1)
                self.assertContains(response, "Download", count=1)

    def test_default_rule_does_not_reset_monitoring(self):
        config = AlertSettings.objects.create(pk=1, minimum_rsa_bits=4096, require_san=False, service_checks_enabled=True)
        form = AlertSettingsForm({"finding_codes": ["CERT_EXPIRED"], "cooldown_minutes": 60,
                                  "repeat_days": 0, "smtp_security": "starttls", "subject_prefix": "Tests"}, config=config)
        self.assertTrue(form.is_valid(), form.errors)
        saved = form.save()
        self.assertTrue(saved.service_checks_enabled)
        self.assertFalse(saved.require_san)
        self.assertEqual(saved.minimum_rsa_bits, 4096)
        self.assertEqual(saved.rule.name, "Default - Expired Certificate")
        self.assertEqual(saved.rule.finding_codes, ["CERT_EXPIRED"])
        self.assertFalse(saved.rule.categories)

    def test_api_rejects_unknown_or_contradictory_triggers(self):
        for attrs in ({"finding_codes": ["UNKNOWN"]}, {"finding_codes": []},
                      {"finding_codes": ["CERT_EXPIRED"], "categories": ["chain"]}):
            serializer = AlertRuleSerializer(data={"name": "Rule", **attrs})
            self.assertFalse(serializer.is_valid())
            self.assertTrue("finding_codes" in serializer.errors or "categories" in serializer.errors, serializer.errors)

    def test_bulk_conditions_replace_the_category_filter(self):
        from ..operational_views import AlertRuleBulkEditView
        rule = AlertRule(categories=["validity"], finding_codes=["BUNDLE_INCOMPLETE"])
        view = AlertRuleBulkEditView()
        view.pre_save_operations(SimpleNamespace(changed_data=[]), rule)
        self.assertEqual(rule.categories, ["validity"])
        view.pre_save_operations(SimpleNamespace(changed_data=["finding_codes"],
                                 cleaned_data={"finding_codes": rule.finding_codes}), rule)
        self.assertEqual(selected_codes(rule), ["BUNDLE_INCOMPLETE"])

    def test_settings_api_preserves_scope(self):
        rule = AlertRule.objects.create(name="Lab", enabled=False, categories=["validity"])
        config = AlertSettings.objects.create(pk=1, rule=rule)
        serializer = AlertSettingsSerializer(data={"minimum_rsa_bits": 3072}, context={"config": config})
        self.assertTrue(serializer.is_valid(), serializer.errors)
        saved = serializer.save()
        self.assertCountEqual(selected_codes(saved.rule), ["CERT_EXPIRING", "CERT_EXPIRED", "CERT_NOT_YET_VALID"])

    def test_webhook_secrets_are_write_only_and_preserved(self):
        channel = AlertChannel.objects.create(name="Internal", channel_type="webhook",
            webhook_url_encrypted=encrypt_text("https://example.test/private-endpoint"),
            webhook_headers_encrypted=encrypt_json({"Authorization": "saved-token"}))
        original = channel.webhook_url_encrypted, channel.webhook_headers_encrypted
        page = self.client.get(route("alertchannel_edit", channel.pk))
        self.assertNotContains(page, "saved-token")
        self.assertNotContains(page, "private-endpoint")
        form = AlertChannelForm({"name": "Updated", "channel_type": "webhook", "webhook_method": "POST",
                                 "webhook_headers_key": [""], "webhook_headers_value": [""]}, instance=channel)
        self.assertTrue(form.is_valid(), form.errors)
        result = form.save()
        self.assertEqual(original, (result.webhook_url_encrypted, result.webhook_headers_encrypted))

    def test_metadata_versions_integrity_and_round_trip(self):
        service = Service.objects.create(name="Example")
        row = serialize_object(service, self.user)
        self.assertEqual(row["plugin_version"], __version__)
        service.delete()
        records = {"objects.json": json.dumps([row], cls=DjangoJSONEncoder).encode()}
        for invalid in (make_archive(records, version="1.0.0"), make_archive(records, corrupt=True),
                        json.dumps([row, {**row, "plugin_version": None}], cls=DjangoJSONEncoder).encode()):
            with self.assertRaises(BackupError):
                import_metadata(invalid, self.user)
            self.assertFalse(Service.objects.exists())
        result = import_metadata(make_archive(records), self.user)
        self.assertEqual(result["imported"], 1)

    def test_nested_incompatible_export_rejected_before_parsing(self):
        invalid = make_archive({"example.pem": b"invalid"}, version="1.0.0")
        for data in (invalid, make_archive({"nested.zip": invalid})):
            with self.assertRaisesRegex(UnifiedImportError, "Unsupported export version"):
                parse_uploads([UploadItem("inventory.zip", data)])
