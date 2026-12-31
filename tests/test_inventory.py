"""NetBox inventory, alert conditions and widget regression tests."""
from datetime import timedelta
from io import BytesIO
from unittest.mock import patch
from zipfile import ZipFile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from django.contrib.auth import get_user_model
from django.test import RequestFactory, TestCase
from django.utils import timezone
from django.utils.html import strip_tags

from netbox_certificates.api.inventory_serializers import AlertRuleSerializer
from netbox_certificates.dashboard import CertificateExpirationWidget
from netbox_certificates.models import Bundle, Certificate, CSR, PrivateKey
from netbox_certificates.operational_filtersets import AlertRuleFilterSet
from netbox_certificates.operational_forms import AlertRuleBulkEditForm, AlertRuleFilterForm, AlertRuleForm
from netbox_certificates.operational_tables import AlertRuleTable
from netbox_certificates.services.encryption import decrypt_private_key
from netbox_certificates.services.expiry import validity_progress
from netbox_certificates.services.unified_import import UploadItem, import_objects
from netbox_certificates.tables import CertificateTable, CSRTable, PrivateKeyTable
from netbox_certificates.templatetags.certificates import certificate_validity


class InventoryTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = get_user_model().objects.create_user(username="inventory-admin", is_superuser=True)

    def setUp(self):
        self.request = RequestFactory().get("/")
        self.request.user = self.admin

    def test_netbox_default_columns_and_choices(self):
        defaults = {
            CertificateTable: ["name", "status", "description", "validity", "valid_from", "valid_to",
                               "is_ca", "parent_certificate", "private_key"],
            PrivateKeyTable: ["name", "description", "key_type", "key_size", "certificate", "csr", "bundles"],
            CSRTable: ["name", "description", "key_type", "key_size", "certificate", "private_key", "bundles"],
        }
        for table_class, expected in defaults.items():
            with self.subTest(table=table_class.__name__):
                table = table_class(table_class.Meta.model.objects.none())
                table.configure(self.request)
                self.assertEqual([key for key, _ in table.selected_columns], expected)
                choices = set(dict(table.available_columns))
                self.assertTrue({"created", "last_updated", "id", "tags", "owner", "services", "groups"} <= choices)
                self.assertFalse({"material", "encrypted_material", "public_key_pem", "curve", "subject",
                                  "signature_algorithm", "parsed_metadata", "serial_number"} & set(table.columns.names()))
        self.assertTrue({"alert_trigger", "trigger_unit"} <= set(CertificateTable.base_columns))
        self.assertTrue({"material_sha256", "public_key_fingerprint"} <= set(PrivateKeyTable.base_columns))
        self.assertTrue({"fingerprint_sha256", "public_key_fingerprint"} <= set(CSRTable.base_columns))

    def test_alert_conditions_replace_scopes(self):
        removed = {"services", "groups", "group_id", "service_id", "tag_names", "owner_ids", "categories", "object_types"}
        for fields in (AlertRuleForm().fields, AlertRuleBulkEditForm().fields, AlertRuleFilterForm().fields,
                       AlertRuleFilterSet.base_filters, AlertRuleTable.base_columns, AlertRuleSerializer().fields):
            self.assertFalse(removed.intersection(fields))
        serializer = AlertRuleSerializer(data={
            "name": "scoped", "enabled": False, "finding_codes": ["CERT_EXPIRED"], "groups": [1],
        })
        self.assertFalse(serializer.is_valid())
        self.assertIn("finding_codes", serializer.errors)

    def test_widget_cutoff_is_local_and_strict(self):
        now = timezone.now()
        for n, days in enumerate((-1, 0, 1, 3, 5, 30, 45, 60)):
            Certificate.objects.create(
                name=f"test-{days}-days", valid_from=now - timedelta(days=10),
                valid_to=now + timedelta(days=days), fingerprint_sha256=str(n) * 64,
            )
        self.assertFalse(CertificateExpirationWidget.ConfigForm({"days_remaining": 0}).is_valid())
        with patch("netbox_certificates.dashboard.timezone.now", return_value=now):
            for days, expected in ((3, [1]), (30, [1, 3, 5]), (60, [1, 3, 5, 30, 45])):
                widget = CertificateExpirationWidget(config={"days_remaining": days})
                html = widget.render(self.request)
                self.assertEqual(html.count("<a href="), len(expected))
                for value in expected:
                    self.assertIn(f"test-{value}-days", html)
            self.assertNotIn("test-30-days", CertificateExpirationWidget().render(self.request))
            self.request.user = get_user_model().objects.create_user(username="denied")
            self.assertEqual(widget.render(self.request), "")

    def test_validity_thresholds(self):
        now = timezone.now()
        cert = Certificate(valid_from=now - timedelta(days=50), valid_to=now + timedelta(days=50))
        for percent, color in ((100, "#14753b"), (70, "#14753b"), (69, "#84cc64"), (40, "#84cc64"),
                               (39, "#f5b82e"), (15, "#f5b82e"), (14, "#dc3545"), (0, "#dc3545")):
            progress = validity_progress(cert, cert.valid_to - timedelta(days=percent))
            self.assertEqual(progress["color"], color)
            self.assertEqual(progress["duration"], f"{percent} days")
        with patch("netbox_certificates.services.expiry.timezone.now", return_value=now):
            html = certificate_validity(cert)
        self.assertNotIn("%", strip_tags(html))
        self.assertIn(">50 days</strong>", html)
        self.assertNotIn(">Valid<", html)

    def test_mixed_archive_retains_only_parsed_objects(self):
        now = timezone.now()
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "test.example.org")])
        csr = x509.CertificateSigningRequestBuilder().subject_name(subject).sign(key, hashes.SHA256())
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
                .serial_number(1).not_valid_before(now).not_valid_after(now + timedelta(days=90))
                .sign(key, hashes.SHA256()))
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        data = BytesIO()
        with ZipFile(data, "w") as archive:
            archive.writestr("sensitive.cer", cert.public_bytes(serialization.Encoding.DER))
            archive.writestr("sensitive.csr", csr.public_bytes(serialization.Encoding.PEM))
            archive.writestr("sensitive.key", pem)
        result = import_objects(uploads=[UploadItem("sensitive.zip", data.getvalue())],
                                allowed_kinds={"certificate", "csr", "private_key"})
        self.assertEqual(len(result["created"]), 3)
        bundle = Bundle.objects.get()
        self.assertEqual(bundle.certificate.material.encode(), cert.public_bytes(serialization.Encoding.PEM))
        self.assertEqual(bundle.csr.material.encode(), csr.public_bytes(serialization.Encoding.PEM))
        self.assertEqual(decrypt_private_key(bundle.private_key.encrypted_material), pem)
        for model in (Certificate, PrivateKey, CSR, Bundle):
            fields = {field.name for field in model._meta.get_fields()}
            self.assertFalse({"source_filename", "source_format", "archive_format", "encrypted_archive", "import_report"} & fields)
            self.assertNotIn("sensitive.", str(model.objects.get().serialize_object()))
