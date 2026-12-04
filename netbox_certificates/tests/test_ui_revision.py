from django import forms
from django.test import TestCase
from django.http import QueryDict
from django.contrib.auth import get_user_model
from django.urls import reverse
from ..structured_forms import EntriesField, SettingsField
from ..operational_forms import AlertRuleForm, AlertChannelForm, ServiceForm
from ..inventory_views import CertificateAuthorityForm, CertificateTemplateForm, CertificateAuthorityTable, CertificateTemplateTable
from ..operational_tables import AlertChannelTable


class UIRevisionTests(TestCase):
    def test_scopes_are_selectors_and_collections_are_entry_rows(self):
        rule = AlertRuleForm()
        for name in ("finding_codes", "categories", "severities", "statuses", "object_types", "tag_names", "owner_ids"):
            self.assertIsInstance(rule.fields[name], forms.MultipleChoiceField)
        self.assertIsInstance(AlertChannelForm().fields["recipients"], EntriesField)
        self.assertIsInstance(ServiceForm().fields["monitoring_overrides"], SettingsField)
        self.assertIsInstance(CertificateAuthorityForm().fields["crl_urls"], EntriesField)
        self.assertIsInstance(CertificateTemplateForm().fields["defaults"], SettingsField)

    def test_structured_values_round_trip_and_validate(self):
        field = ServiceForm().fields["monitoring_overrides"]
        values = field.widget.decompress({"crl": "enabled", "ocsp": "disabled"})
        self.assertEqual(field.clean(values), {"crl": "enabled", "ocsp": "disabled"})
        recipients = AlertChannelForm().fields["recipients"]
        self.assertEqual(recipients.clean(["a@example.test", ""]), ["a@example.test"])
        with self.assertRaises(forms.ValidationError):
            recipients.clean(["not-an-email"])
        template = CertificateTemplateForm().fields["defaults"]
        values = template.widget.decompress({"common_name": "example.test", "request_ca": False})
        result = template.clean(values)
        self.assertEqual(result["common_name"], "example.test")
        self.assertIs(result["request_ca"], False)

    def test_inventory_columns_and_secret_exclusion(self):
        from .. import tables, operational_tables
        from ..history_tables import HISTORY_TABLES
        from ..table_fields import SENSITIVE_FIELDS
        classes = {CertificateAuthorityTable, CertificateTemplateTable, *HISTORY_TABLES.values()}
        for module in (tables, operational_tables):
            classes.update(value for value in vars(module).values() if isinstance(value, type) and hasattr(value, "base_columns") and getattr(value._meta, "model", None) is not None and value.__module__ == module.__name__)
        for table in classes:
            for field in table._meta.model._meta.concrete_fields:
                if field.name.endswith("_encrypted") or field.name in SENSITIVE_FIELDS:
                    self.assertNotIn(field.name, table.base_columns)
                else:
                    self.assertIn(field.name, table.base_columns)

    def test_new_controls_render_on_native_pages(self):
        user = get_user_model().objects.create_superuser(username="ui-revision", password="test-only")
        self.client.force_login(user)
        for name in ("dashboard", "import_objects", "csr_generate", "alertchannel_add", "alertrule_add", "certificateauthority_add", "certificatetemplate_add", "service_add", "service_history", "revocation_history", "key_history"):
            response = self.client.get(reverse("plugins:netbox_certificates:" + name))
            self.assertEqual(response.status_code, 200, name)
            if name in {"certificateauthority_add", "certificatetemplate_add", "service_add"}:
                self.assertContains(response, 'id="id_owner"', count=1)
                self.assertContains(response, 'id="id_comments"', count=1)
        response = self.client.get(reverse("plugins:netbox_certificates:settings_category", kwargs={"category": "security"}))
        self.assertContains(response, "Allowed CIDRs")
        self.assertNotContains(response, 'textarea name="network_policy"')
        response = self.client.get(reverse("plugins:netbox_certificates:certificatetemplate_add"))
        from html.parser import HTMLParser
        class Inputs(HTMLParser):
            required_defaults = []
            def handle_starttag(self, tag, attrs):
                attrs = dict(attrs)
                if attrs.get("name", "").startswith("defaults_") and "required" in attrs:
                    self.required_defaults.append(attrs["name"])
        inputs = Inputs()
        inputs.feed(response.content.decode())
        self.assertEqual(inputs.required_defaults, [], "Template defaults must allow global defaults")

    def test_findings_table_links_evidence_and_escaping(self):
        from django.contrib.contenttypes.models import ContentType
        from ..models import Certificate
        from ..operational_models import HealthFinding
        user = get_user_model().objects.create_superuser(username="findings-ui", password="test-only")
        self.client.force_login(user)
        certificate = Certificate.objects.create(name="Visible example")
        HealthFinding.objects.create(code="CERT_EXPIRED", category="validity", severity="critical",
            object_type=ContentType.objects.get_for_model(certificate), object_id=certificate.pk,
            summary="Expired <script>", evidence={"days_remaining": -1}, fingerprint="a"*64)
        response = self.client.get(reverse("plugins:netbox_certificates:dashboard"))
        self.assertContains(response, "Expired &lt;script&gt;")
        self.assertContains(response, "Days remaining:")
        self.assertContains(response, certificate.get_absolute_url())
        self.assertContains(response, "FindingTable_config")

    def test_browser_field_submissions_persist(self):
        from ..operational_models import AlertSettings
        from ..services.encryption import decrypt_json
        data = QueryDict(mutable=True)
        data.update({"name": "UI webhook", "channel_type": "webhook", "webhook_url": "https://example.test/events", "webhook_method": "POST", "subject_prefix": "SSL", "smtp_port": "587"})
        data.setlist("webhook_headers_key", ["X-Example", ""])
        data.setlist("webhook_headers_value", ["fixture", ""])
        form = AlertChannelForm(data)
        self.assertTrue(form.is_valid(), form.errors)
        channel = form.save()
        self.assertEqual(decrypt_json(channel.webhook_headers_encrypted), {"X-Example": "fixture"})
        fields = CertificateTemplateForm().fields["defaults"].names
        data = {"name": "Typed defaults", f"defaults_{fields.index('common_name')}": "example.test", f"defaults_{fields.index('request_ca')}": "false", f"defaults_{fields.index('sans')}_key": ["DNS", "IP"], f"defaults_{fields.index('sans')}_value": ["example.test", "192.0.2.1"]}
        form = CertificateTemplateForm(data)
        self.assertTrue(form.is_valid(), form.errors)
        template = form.save()
        self.assertEqual(template.defaults["sans"], "DNS:example.test\nIP:192.0.2.1")
        self.assertIs(template.defaults["request_ca"], False)
        user = get_user_model().objects.create_superuser(username="network-ui", password="test-only")
        self.client.force_login(user)
        response = self.client.post(reverse("plugins:netbox_certificates:settings_category", kwargs={"category": "security"}), {
            "minimum_rsa_bits": "2048", "network_policy_0": "false", "network_policy_3_value": ["192.0.2.0/24"], "network_policy_5_value": ["443"], "network_policy_6": ["https"],
        })
        self.assertEqual(response.status_code, 302)
        self.assertEqual(AlertSettings.objects.get(pk=1).network_policy, {"enabled": False, "allowed_cidrs": ["192.0.2.0/24"], "allowed_ports": [443], "allowed_schemes": ["https"]})

    def test_alert_settings_preserve_headers_and_api_dictionary(self):
        from ..alert_settings import AlertSettingsForm
        from ..api.alert_settings import AlertSettingsSerializer
        from rest_framework import serializers
        form = AlertSettingsForm()
        field = form.fields["webhook_headers"]
        raw = field.widget.value_from_datadict({"webhook_headers_key": [""], "webhook_headers_value": [""]}, {}, "webhook_headers")
        self.assertIsNone(field.clean(raw))
        self.assertEqual(field.clean({}), {})
        self.assertEqual(field.clean({"X-Test": "value"}), {"X-Test": "value"})
        self.assertIsInstance(AlertSettingsSerializer().fields["webhook_headers"], serializers.JSONField)
        self.assertIsInstance(form.fields["recipients"], EntriesField)

    def test_invalid_entries_redisplay_and_bulk_blanks_preserve(self):
        from ..operational_forms import AlertChannelBulkEditForm
        field = AlertChannelBulkEditForm().fields["recipients"]
        self.assertIsNone(field.clean([""]))
        header = AlertChannelForm().fields["webhook_headers"]
        with self.assertRaises(forms.ValidationError):
            header.clean("bad headers")
        self.assertIn("bad headers", header.widget.render("headers", "bad headers"))

    def test_manual_links_use_named_object_pickers(self):
        from django.contrib.contenttypes.models import ContentType
        from ..models import Certificate
        from ..operational_forms import ObjectLinkForm, ObjectIDChoiceField
        user = get_user_model().objects.create_superuser(username="link-ui", password="test-only")
        source = Certificate.objects.create(name="Link source", fingerprint_sha256="a" * 64)
        target = Certificate.objects.create(name="Link target", fingerprint_sha256="b" * 64)
        content_type = ContentType.objects.get_for_model(Certificate)
        form = ObjectLinkForm({"source_type": content_type.pk, "source_object_id": source.pk,
            "target_type": content_type.pk, "target_object_id": target.pk, "relationship": "related"}, user=user)
        self.assertIsInstance(form.fields["source_object_id"], ObjectIDChoiceField)
        self.assertTrue(form.is_valid(), form.errors)
        link = form.save()
        self.assertEqual(link.source, source)
        self.client.force_login(user)
        response = self.client.get(reverse("plugins:netbox_certificates:objectlink_add"), {"source_type": content_type.pk})
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'select name="source_object_id"')
