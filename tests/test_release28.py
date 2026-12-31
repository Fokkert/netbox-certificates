"""Cross-surface transfer permissions and monitoring regressions for 2.8."""
from datetime import timedelta
from io import BytesIO
import json
from types import SimpleNamespace
from unittest.mock import Mock, patch
from zipfile import ZipFile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from django.contrib.auth import get_user_model
from django.contrib.contenttypes.models import ContentType
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, TestCase
from django.urls import reverse
from django.utils import timezone
from users.models import ObjectPermission, Token

from netbox_certificates.jobs import (
    CertificateAlertJob, CertificateHealthAndAlertJob, CertificateRevocationJob, RevocationContinuationJob,
)
from netbox_certificates.models import Certificate, Bundle, PrivateKey, Service, CSR
from netbox_certificates.operational_models import AlertChannel, AlertRule, AlertSettings, HealthFinding
from netbox_certificates.services.alerts import dispatch_alerts
from netbox_certificates.services.encryption import encrypt_private_key
from netbox_certificates.services.health import refresh_health_findings
from netbox_certificates.services.linker import ensure_automatic_bundle
from netbox_certificates.services.metadata_import import import_metadata
from netbox_certificates.services.revocation import check

UI = "plugins:netbox_certificates:"
API = "plugins-api:netbox_certificates-api:"


def cert(index=1, days=2, **kwargs):
    now = timezone.now()
    return Certificate.objects.create(name=f"cert-{index}", fingerprint_sha256=str(index).zfill(64),
        public_key_fingerprint=kwargs.pop("fp", str(index).zfill(64)), valid_from=now-timedelta(days=30),
        valid_to=now+timedelta(days=days), **kwargs)


def archive(response):
    return ZipFile(BytesIO(b"".join(response.streaming_content)))


class TransferTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user(username="operator")
        self.client.force_login(self.user)
        self.api = Client()
        self.key = ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())

    def token(self, write=True):
        token = Token.objects.create(user=self.user, write_enabled=write)
        return {"HTTP_AUTHORIZATION": token.get_auth_header_prefix() + token.token}

    def grant(self, model, *actions, **constraints):
        permission = ObjectPermission.objects.create(name=f"{model.__name__} {actions}",
            actions=list(actions), constraints=constraints or None)
        permission.users.add(self.user)
        permission.object_types.add(ContentType.objects.get_for_model(model))

    def base(self):
        self.grant(Certificate, "view_plugin")

    def test_base_required_for_ui_api_and_previews(self):
        self.grant(PrivateKey, "add", "view", "download")
        token = self.token()
        for name in ("import_objects", "inventory_export", "privatekey_material_export", "dashboard"):
            self.assertEqual(self.client.get(reverse(UI+name)).status_code, 403)
        for name in ("import-objects", "export-inventory", "import-metadata"):
            self.assertEqual(self.api.post(reverse(API+name), {"preview": "1"}, **token).status_code, 403)
        self.assertEqual(self.api.get(reverse(API+"privatekey-list"), **token).status_code, 403)

    def test_import_permission_and_token(self):
        self.base()
        self.grant(PrivateKey, "view")
        self.assertEqual(self.client.get(reverse(UI+"import_objects")).status_code, 403)
        url = reverse(API+"import-objects")
        self.assertEqual(self.api.post(url, {"files": SimpleUploadedFile("input.key", self.key)}, **self.token()).status_code, 403)
        self.grant(PrivateKey, "add")
        self.assertEqual(self.api.post(url, {"files": SimpleUploadedFile("input.key", self.key)}, **self.token(False)).status_code, 403)
        self.assertFalse(PrivateKey.objects.exists())
        token = self.token()
        response = self.api.post(url, {"files": SimpleUploadedFile("input.key", self.key), "preview": "1"}, **token)
        self.assertEqual(response.status_code, 200, response.content[:250])
        self.assertEqual(response.json()["counts"]["create"], 1)
        self.assertFalse(PrivateKey.objects.exists())
        response = self.api.post(url, {"files": SimpleUploadedFile("input.key", self.key)}, **token)
        self.assertEqual(response.status_code, 201, response.content[:250])
        self.assertEqual(PrivateKey.objects.count(), 1)
        self.assertNotIn(b"PRIVATE KEY", response.content)

    def test_key_and_csr_create_one_bundle_without_change_permission(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        key = serialization.load_pem_private_key(self.key, password=None)
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "example.org")])
        csr = x509.CertificateSigningRequestBuilder().subject_name(name).sign(key, hashes.SHA256())
        data = self.key + csr.public_bytes(serialization.Encoding.PEM)
        self.base()
        for model in (PrivateKey, CSR, Bundle):
            self.grant(model, "view", "add")
        token = self.token()

        def upload(**kwargs):
            return self.api.post(reverse(API+"import-objects"),
                                 {"files": SimpleUploadedFile("combined.pem", data), **kwargs}, **token)

        response = upload(preview="1")
        self.assertEqual(response.status_code, 200, response.content[:250])
        self.assertEqual(response.json()["counts"]["bundles reconciled"], 1)
        self.assertFalse(Bundle.objects.exists())
        self.assertEqual(upload().status_code, 201)
        bundle = Bundle.objects.get()
        self.assertEqual(bundle.private_key, PrivateKey.objects.get())
        self.assertEqual(bundle.csr, CSR.objects.get())
        self.assertEqual(upload().status_code, 403)
        self.grant(Bundle, "change")
        self.assertEqual(upload().status_code, 201)
        self.assertEqual(Bundle.objects.count(), 1)

    def test_direct_key_creation(self):
        self.base()
        self.grant(PrivateKey, "view", "add")
        url = reverse(API+"privatekey-list")
        data = {"name": "test", "key_material": self.key.decode()}
        self.assertEqual(self.api.post(url, data, **self.token(False)).status_code, 403)
        response = self.api.post(url, data, **self.token())
        self.assertEqual(response.status_code, 201, response.content[:250])
        self.assertNotIn(b"PRIVATE KEY", response.content)

    def test_ui_preview_is_atomic_and_material_only(self):
        self.base()
        self.grant(PrivateKey, "view", "add", "download")
        url = reverse(UI+"import_objects")
        response = self.client.post(url, {"files": SimpleUploadedFile("original.key", self.key), "preview": "1"})
        self.assertContains(response, "Validation passed")
        self.assertContains(response, "Proceed with import")
        self.assertNotContains(response, "Return to the original tab")
        self.assertNotContains(response, "Transfers omit database links")
        self.assertNotIn(b"PRIVATE KEY", response.content)
        self.assertFalse(PrivateKey.objects.exists())
        response = self.client.post(url, {"files": SimpleUploadedFile("original.key", self.key)})
        self.assertEqual(response.status_code, 302)
        export = reverse(UI+"inventory_export")
        preview = self.client.post(export, {"types": ["privatekey"], "preview": "1"})
        self.assertContains(preview, "Proceed with export")
        self.assertNotContains(preview, "Return to the original tab")
        self.assertNotContains(preview, "Transfers omit database links")
        self.assertNotIn(b"PRIVATE KEY", preview.content)
        with archive(self.client.post(export, {"types": ["privatekey"]})) as data:
            self.assertEqual(len(data.namelist()), 1)
            filename, = data.namelist()
            self.assertNotIn("original", filename)
            self.assertEqual(data.read(filename), self.key)

    def test_api_export_preview_and_download_scope(self):
        self.base()
        self.grant(PrivateKey, "view")
        a, b = [PrivateKey.objects.create(name=name, public_key_fingerprint=name*64,
            encrypted_material=encrypt_private_key(self.key)) for name in ("a", "b")]
        self.grant(PrivateKey, "download", pk=a.pk)
        self.grant(Bundle, "view", "export", "export_pfx")
        token = self.token()
        self.assertEqual(self.api.get(reverse(API+"privatekey-download", args=[a.pk]), **token).status_code, 200)
        self.assertEqual(self.api.get(reverse(API+"privatekey-download", args=[b.pk]), **token).status_code, 403)
        self.assertEqual(self.api.get(reverse(API+"privatekey-download", args=[a.pk]), **self.token(False)).status_code, 403)
        url = reverse(API+"privatekey-export-material")
        self.assertEqual(self.api.get(url+"?preview=1", **token).json()["bytes"], len(self.key))
        with archive(self.api.get(url, **token)) as result:
            self.assertEqual(len(result.namelist()), 1)
        bundle = Bundle.objects.create(name="blocked", private_key=b)
        for preview in ("1", "0"):
            self.assertEqual(self.api.post(reverse(API+"bundle-export", args=[bundle.pk]), {"preview": preview}, **token).status_code, 403)
            self.assertEqual(self.api.post(reverse(API+"export-inventory"), {"types": ["bundle"], "preview": preview}, **token).status_code, 403)
            self.assertEqual(self.client.post(reverse(UI+"bundle_export", args=[bundle.pk]), {"archive_format":"zip", "preview":preview}).status_code, 403)

    def test_native_csv_excludes_identifiers_and_relationships(self):
        self.base()
        self.grant(Certificate, "view")
        item = cert()
        response = self.client.get(reverse(UI+"certificate_list"), {"export": ""})
        self.assertEqual(response.status_code, 200)
        body = (b"".join(response.streaming_content) if response.streaming else response.content).decode()
        self.assertIn(item.name, body)
        for forbidden in ("Private key", "Parent certificate", "ID", "Created", "Groups", "Material"):
            self.assertNotIn(forbidden, body.splitlines()[0])

    def test_bundle_certificate_permissions_and_archives(self):
        self.base()
        self.grant(Bundle, "view", "export")
        self.grant(PrivateKey, "view", "download")
        self.grant(Certificate, "view")
        item = cert()
        key = PrivateKey.objects.create(name="first", public_key_fingerprint=item.public_key_fingerprint,
                                        encrypted_material=encrypt_private_key(self.key))
        bundle = Bundle.objects.create(name="example", certificate=item, private_key=key)
        ui, api = reverse(UI+"bundle_export", args=[bundle.pk]), reverse(API+"bundle-export", args=[bundle.pk])
        token = self.token()
        self.assertEqual(self.client.post(ui, {"archive_format":"zip"}).status_code, 403)
        self.assertEqual(self.api.post(api, {}, **token).status_code, 403)
        self.grant(Certificate, "download")
        self.assertContains(self.client.post(ui, {"archive_format":"zip", "preview":"1"}), "Export preview")
        self.assertEqual(self.api.post(api, {"preview": True}, **token).json()["files"], 2)
        for result in (archive(self.client.post(ui, {"archive_format":"zip"})),
                       ZipFile(BytesIO(self.api.post(api, {}, **token).content))):
            with result:
                self.assertEqual(len(result.namelist()), 2)
                self.assertTrue(all(name.endswith((".crt", ".key")) for name in result.namelist()))

    def test_invalid_and_unauthorized_mixed_input_rolls_back(self):
        self.base()
        self.grant(Certificate, "view", "add")
        token = self.token()
        for data in (self.key, b"invalid"):
            for mode in ("1", "0"):
                response = self.api.post(reverse(API+"import-objects"), {
                    "files": SimpleUploadedFile("input.pem", data), "preview":mode}, **token)
                self.assertEqual(response.status_code, 400)
                self.assertFalse(PrivateKey.objects.exists())
        response = self.api.post(reverse(API+"import-objects"), {
            "files": SimpleUploadedFile("input.pem", self.key), "groups":[1]}, **token)
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"material only", response.content)

    @patch("netbox_certificates.services.alerts.send_test_channel", return_value={})
    def test_channel_test_requires_view_and_scoped_test_permission(self, send):
        self.base()
        self.grant(AlertChannel, "view")
        first, second = [AlertChannel.objects.create(name=n, channel_type="mattermost") for n in ("one", "two")]
        self.grant(AlertChannel, "test", pk=first.pk)
        token = self.token()
        for channel, ok in [(first, True), (second, False)]:
            ui = reverse(UI+"alertchannel_test", args=[channel.pk])
            api = reverse(API+"alertchannel-test", args=[channel.pk])
            self.assertEqual(self.api.post(api, **self.token(False)).status_code, 403)
            self.assertEqual(self.api.post(api, **token).status_code, 200 if ok else 403)
            self.assertEqual(self.client.post(ui).status_code, 302 if ok else 404)
        self.assertEqual(send.call_count, 2)

    @patch("netbox_certificates.services.revocation.check", return_value=[])
    def test_revocation_permission_matches_both_interfaces(self, execute):
        self.base()
        self.grant(Certificate, "view")
        first, second = cert(), cert(2)
        self.grant(Certificate, "check_revocation", pk=first.pk)
        token = self.token()
        for item, ok in [(first, True), (second, False)]:
            ui = reverse(UI+"certificate_check_revocation", args=[item.pk])
            api = reverse(API+"certificate-check-revocation", args=[item.pk])
            self.assertEqual(self.client.post(ui).status_code, 302 if ok else 404)
            self.assertEqual(self.api.post(api, **token).status_code, 200 if ok else 403)
            self.assertEqual(self.api.post(api, **self.token(False)).status_code, 403)
        self.assertEqual(execute.call_count, 2)

    def test_group_service_import_admin_only(self):
        self.base()
        self.grant(Service, "view", "add", "change", "archive_export")
        self.assertEqual(self.client.get(reverse(UI+"service_restore")).status_code, 403)
        self.assertEqual(self.api.post(reverse(API+"import-metadata"), **self.token()).status_code, 403)
        self.assertEqual(self.client.get(reverse(UI+"settings")).status_code, 403)
        self.assertEqual(self.api.get(reverse(API+"alert-settings"), **self.token()).status_code, 403)

    def test_service_round_trip_ignores_links_and_version(self):
        self.user.is_superuser = True
        self.user.save()
        service = Service.objects.create(name="example", port=8443, description="internal")
        service.certificates.add(cert())
        response = self.api.get(reverse(API+"service-export-archive"), **self.token())
        with archive(response) as result:
            self.assertEqual(result.namelist(), ["objects.json"])
            data = result.read("objects.json")
        for key in (b"plugin_version", b"certificate_ids", b"relationships", b"internal", b'"id"', b"owner"):
            self.assertNotIn(key, data)
        service.port = 443
        service.save()
        current = cert(2)
        service.certificates.set([current])
        import_metadata(data, self.user, preview=True)
        service.refresh_from_db()
        self.assertEqual(service.port, 443)
        import_metadata(data, self.user)
        service.refresh_from_db()
        self.assertEqual(service.port, 8443)
        row = {"plugin_version":"2.6.0", "id":987, "attributes":{"name":"example","port":9443,"owner":987},
               "type":"netbox_certificates.service", "relationships":{"certificates":[]}}
        import_metadata(json.dumps(row).encode(), self.user)
        self.assertEqual(list(service.certificates.all()), [current])
        service.refresh_from_db()
        self.assertEqual(service.port, 9443)

    def test_policy_does_not_create_channels(self):
        self.user.is_superuser = True
        self.user.save()
        response = self.api.patch(reverse(API+"alert-settings"), {"service_checks_enabled": True},
                                     content_type="application/json", **self.token())
        self.assertEqual(response.status_code, 200, response.content[:250])
        self.assertTrue(AlertSettings.objects.get(pk=1).service_checks_enabled)
        self.assertFalse(AlertRule.objects.exists())
        self.assertFalse(AlertChannel.objects.exists())
        self.assertNotContains(self.client.get(reverse(UI+"settings")), "Alert setup")
        self.assertContains(self.client.get(reverse(UI+"dashboard")), "Failures in 24 hours")


class MonitoringTests(TestCase):
    def setUp(self):
        self.settings = AlertSettings.objects.update_or_create(pk=1, defaults={
            "service_checks_enabled": True, "revocation_enabled": True,
            "monitoring_defaults": {"ocsp": True, "crl": True}})[0]
        self.channel = AlertChannel.objects.create(name="chat", channel_type="mattermost", retry_attempts=1)
        self.rule = AlertRule.objects.create(name="expires", finding_codes=["CERT_EXPIRING", "CERT_EXPIRED"],
                                              notify_on_recovery=True, repeat_minutes=0)
        self.rule.channels.add(self.channel)

    @patch("netbox_certificates.services.mattermost.send")
    def test_escalation_without_recovery(self, send):
        item = cert()
        refresh_health_findings()
        self.assertEqual(dispatch_alerts()["delivered"], 1)
        item.valid_to = timezone.now() - timedelta(minutes=1)
        item.save()
        refresh_health_findings()
        self.assertEqual(dispatch_alerts()["delivered"], 1)
        self.assertEqual(send.call_args.args[1]["finding"]["code"], "CERT_EXPIRED")
        self.assertEqual(dispatch_alerts()["delivered"], 0)

    @patch("netbox_certificates.services.mattermost.send")
    def test_expiration_between_scans(self, send):
        item = cert(days=12 / 1440, alert_trigger=5, trigger_unit="minute")
        refresh_health_findings()
        self.assertEqual(dispatch_alerts()["delivered"], 0)
        with patch("django.utils.timezone.now", return_value=item.valid_to + timedelta(minutes=4)):
            self.assertEqual(dispatch_alerts()["delivered"], 1)
            self.assertEqual(send.call_args.args[1]["finding"]["code"], "CERT_EXPIRED")
            refresh_health_findings()
            self.assertEqual(dispatch_alerts()["delivered"], 0)
        self.assertEqual(HealthFinding.objects.get(code="CERT_EXPIRING").details["resolution"], "superseded")

    @patch("netbox_certificates.jobs.dispatch_alerts", return_value={"delivered": 1})
    @patch("netbox_certificates.jobs.refresh_health_findings", side_effect=RuntimeError("scan failed"))
    def test_alert_job_independent_of_failed_scan(self, scan, dispatch):
        runner = SimpleNamespace(job=SimpleNamespace(), logger=Mock())
        with self.assertRaises(RuntimeError):
            CertificateHealthAndAlertJob.run(runner)
        self.assertEqual(CertificateAlertJob.run(runner)["alerts"]["delivered"], 1)
        CertificateAlertJob.run(runner)
        dispatch.assert_called_once()
        self.settings.refresh_from_db()
        self.assertIsNone(self.settings.last_health_scan)
        self.assertIsNotNone(self.settings.last_alert_evaluation)

    @patch("netbox_certificates.services.mattermost.send")
    def test_recheck_before_each_channel(self, send):
        item = cert()
        self.rule.channels.add(AlertChannel.objects.create(name="another", channel_type="mattermost"))
        refresh_health_findings()
        send.side_effect = lambda *args: Certificate.objects.filter(pk=item.pk).update(lifecycle="retired")
        self.assertEqual(dispatch_alerts()["delivered"], 1)
        send.assert_called_once()

    def test_deleted_target_retains_history(self):
        item = cert()
        refresh_health_findings()
        item.delete()
        previous = HealthFinding.objects.get()
        self.assertEqual(previous.status, "resolved")
        HealthFinding.objects.filter(pk=previous.pk).update(status="active", details={"kept": True})
        self.assertEqual(refresh_health_findings()["active"], 0)
        previous.refresh_from_db()
        self.assertTrue(previous.details["kept"])
        self.assertEqual(previous.details["resolution"], "superseded")

    def test_superseded_only_monitored_when_assigned(self):
        item = cert(lifecycle="superseded")
        refresh_health_findings()
        self.assertFalse(HealthFinding.objects.exists())
        service = Service.objects.create(name="live")
        service.certificates.add(item)
        refresh_health_findings()
        self.assertTrue(HealthFinding.objects.filter(code="CERT_EXPIRING", status="active").exists())

    @patch("netbox_certificates.services.endpoint_check.certificate_fingerprint")
    def test_each_target_uses_own_sni_unless_overridden(self, probe):
        from netbox_certificates.operational_forms import ServiceForm
        form = ServiceForm(data={
            "name": "test", "primary_url": "https://one.example.org",
            "additional_urls": "https://two.example.org:8443", "enabled": "on",
            "check_additional_urls": "on", "certificate_check_enabled": "on", "protocol": "https",
            "service_type": "website", "status": "active", "deployment": "Generic TLS Endpoint",
            "environment": "production", "criticality": "medium",
        })
        self.assertTrue(form.is_valid(), form.errors)
        service = form.instance
        self.assertFalse(service.sni_name)
        item = cert(days=90)
        service.save()
        service.certificates.add(item)
        probe.return_value = item.fingerprint_sha256
        for sni in ("", "one.example.org", "shared.example.org"):
            service.sni_name = sni
            service.save()
            probe.reset_mock()
            refresh_health_findings()
            self.assertEqual([(x.args[0].sni_name, x.args[0].port) for x in probe.call_args_list],
                             [(sni or "one.example.org", 443),
                              ("shared.example.org" if sni == "shared.example.org" else "two.example.org", 8443)])

    @patch("netbox_certificates.services.mattermost.send")
    @patch("netbox_certificates.services.endpoint_check.certificate_fingerprint")
    def test_removed_endpoint_no_delivery_or_recovery(self, probe, send):
        item = cert(days=90)
        service = Service.objects.create(name="live", primary_url="https://one.example.org",
            additional_urls=["https://two.example.org"], check_additional_urls=True, certificate_check_enabled=True)
        service.certificates.add(item)
        self.rule.finding_codes = ["SERVICE_CERTIFICATE_MISMATCH"]
        self.rule.save()
        probe.return_value = "f"*64
        refresh_health_findings()
        self.assertEqual(dispatch_alerts()["delivered"], 2)
        service.primary_url = "https://new.example.org"
        service.additional_urls = []
        service.save()
        self.assertEqual(dispatch_alerts(bypass_cooldown=True)["delivered"], 0)
        probe.return_value = item.fingerprint_sha256
        refresh_health_findings()
        self.assertEqual(HealthFinding.objects.filter(code="SERVICE_CERTIFICATE_MISMATCH",
                                                      status="resolved").count(), 2)
        self.assertEqual(dispatch_alerts()["delivered"], 0)

    def test_occurrences_and_retirement(self):
        item = cert()
        refresh_health_findings()
        refresh_health_findings()
        self.assertEqual(HealthFinding.objects.get().occurrence_count, 1)
        item.lifecycle = "retired"
        item.save()
        refresh_health_findings()
        self.assertEqual(HealthFinding.objects.get().status, "resolved")
        service = Service.objects.create(name="live")
        service.certificates.add(item)
        refresh_health_findings()
        self.assertEqual(HealthFinding.objects.get(code="CERT_EXPIRING").occurrence_count, 2)

    @patch("netbox_certificates.services.endpoint_check.certificate_fingerprint")
    def test_port_and_missing_expectation(self, probe):
        item = cert(days=90)
        service = Service.objects.create(name="live", primary_url="https://site.example.org",
            port=8443, certificate_check_enabled=True)
        service.certificates.add(item)
        probe.return_value = "f"*64
        refresh_health_findings()
        self.assertEqual(probe.call_args.args[0].port, 8443)
        mismatch = HealthFinding.objects.get(code="SERVICE_CERTIFICATE_MISMATCH")
        service.certificates.clear()
        probe.reset_mock()
        refresh_health_findings()
        probe.assert_not_called()
        mismatch.refresh_from_db()
        self.assertEqual(mismatch.status, "active")
        service.certificates.add(item)
        probe.side_effect = TimeoutError()
        previous = mismatch.last_detected
        refresh_health_findings()
        mismatch.refresh_from_db()
        self.assertEqual(mismatch.last_detected, previous)
        probe.side_effect = None
        probe.return_value = item.fingerprint_sha256
        service.primary_url = "https://site.example.org:9443"
        service.save()
        refresh_health_findings()
        self.assertEqual(probe.call_args.args[0].port, 9443)
        service.primary_url = "https://site.example.org"
        service.save()
        refresh_health_findings()
        mismatch.refresh_from_db()
        self.assertEqual(mismatch.status, "resolved")

    @patch("netbox_certificates.services.mattermost.send")
    def test_retries_continue_after_outages(self, send):
        cert()
        refresh_health_findings()
        self.rule.repeat_minutes = self.rule.cooldown_minutes = 15
        self.rule.save()
        now = timezone.now()
        for i in range(10):
            with patch("netbox_certificates.services.alerts.timezone.now", return_value=now+timedelta(minutes=30*i)):
                send.side_effect = TimeoutError() if i in (0, 2, 4, 5, 6, 7) else None
                self.assertEqual(dispatch_alerts()["skipped"], 0)
        self.assertEqual(send.call_count, 10)

    @patch("netbox_certificates.services.revocation.check")
    def test_unlimited_revocation_checks(self, check_one):
        first = cert()
        for i in range(2, 106):
            cert(i, revocation_checked_at=timezone.now()-timedelta(days=2))
        self.assertEqual(CertificateRevocationJob.run(None)["checked"], 105)
        self.assertEqual(check_one.call_args_list[0].args[0], first)
        self.assertEqual(check_one.call_count, 105)

    @patch("netbox_certificates.services.revocation.x509.load_pem_x509_certificate")
    @patch("netbox_certificates.services.revocation.fetch_verified")
    def test_revocation_precedence(self, fetch, load):
        issuer = cert(2, is_ca=True)
        item = cert(parent_certificate=issuer, parsed_metadata={
            "crl_urls": ["https://ca.example.org/list"], "ocsp_urls": ["https://ca.example.org/check"]})
        for a, b, result in (("good","unknown","good"), ("unknown","good","good"),
                              ("revoked","good","revoked"), ("good","unknown","revoked")):
            fetch.side_effect = [(a, {}), (b, {})]
            check(item)
            item.refresh_from_db()
            self.assertEqual(item.revocation_status, result)
            self.assertEqual(item.revocation_evidence["result"], result)

    @patch("netbox_certificates.services.revocation.check")
    @patch.object(RevocationContinuationJob, "enqueue")
    def test_slow_job_continues_after_null_and_tied_timestamps(self, enqueue, check_one):
        old = timezone.now() - timedelta(days=2)
        items = [cert(i, revocation_checked_at=None if i <= 2 else old) for i in range(1, 6)]
        runner = SimpleNamespace(logger=Mock())
        with patch("netbox_certificates.jobs.monotonic", side_effect=[0, 200]):
            self.assertTrue(CertificateRevocationJob.run(runner)["continued"])
        for _ in range(3):
            kwargs = enqueue.call_args.kwargs
            with patch("netbox_certificates.jobs.monotonic", side_effect=[0, 200]):
                self.assertTrue(RevocationContinuationJob.run(runner, **kwargs)["continued"])
        self.assertFalse(RevocationContinuationJob.run(runner, **enqueue.call_args.kwargs)["continued"])
        self.assertEqual([call.args[0] for call in check_one.call_args_list], items)

    @patch("netbox_certificates.services.revocation.x509.load_pem_x509_certificate")
    @patch("netbox_certificates.services.revocation.fetch_verified")
    @patch("netbox_certificates.services.mattermost.send")
    def test_revocation_supersedes_errors_and_fallback(self, send, fetch, load):
        from netbox_certificates.activity import RevocationCheckRecord
        self.settings.revocation_strategy = "prefer_crl"
        self.settings.monitoring_defaults.update(notify_crl=True, notify_ocsp=True)
        self.settings.save()
        self.rule.finding_codes = ["CERT_REVOCATION_ERROR", "CERT_REVOCATION_REVOKED", "CERT_REVOCATION_UNKNOWN"]
        self.rule.save()
        item = cert(parent_certificate=cert(2, is_ca=True), parsed_metadata={
            "crl_urls": ["https://ca.example.org/list"], "ocsp_urls": ["https://ca.example.org/check"]})
        fetch.side_effect = [("unknown", {}), TimeoutError(), ("good", {}), TimeoutError(), ("revoked", {})]
        check(item)
        self.assertEqual(HealthFinding.objects.filter(status="active").count(), 2)
        check(item)
        self.assertFalse(HealthFinding.objects.filter(status="active").exists())
        check(item, methods=["crl"])
        self.assertEqual(dispatch_alerts()["delivered"], 1)
        check(item)
        self.assertEqual(dispatch_alerts()["delivered"], 1)
        self.assertEqual(send.call_args.args[1]["finding"]["code"], "CERT_REVOCATION_REVOKED")
        self.assertEqual(HealthFinding.objects.get(status="active").code, "CERT_REVOCATION_REVOKED")
        self.assertEqual(RevocationCheckRecord.objects.filter(certificate_id=item.pk).count(), 5)

    @patch("netbox_certificates.services.mattermost.send")
    def test_pre_upgrade_revocation_error(self, send):
        from netbox_certificates.services.health import _finding
        item = cert(days=90, revocation_status="revoked")
        self.settings.monitoring_defaults.update(notify_crl=True)
        self.settings.save()
        self.rule.finding_codes = ["CERT_REVOCATION_ERROR"]
        self.rule.save()
        error = _finding("CERT_REVOCATION_ERROR", "revocation", "warning", item,
                         "Previous timeout", evidence={"method": "crl"})
        self.assertEqual(dispatch_alerts()["delivered"], 0)
        refresh_health_findings()
        error.refresh_from_db()
        self.assertEqual(error.status, "resolved")
        self.assertEqual(error.details["resolution"], "superseded")
        send.assert_not_called()

    def test_new_request_does_not_rewrite_old_bundle(self):
        item = cert()
        PrivateKey.objects.create(name="existing", public_key_fingerprint=item.public_key_fingerprint)
        old = ensure_automatic_bundle(item)
        request = CSR.objects.create(name="new", public_key_fingerprint=item.public_key_fingerprint,
                                     fingerprint_sha256="d"*64)
        ensure_automatic_bundle(request)
        ensure_automatic_bundle(cert(2, fp=item.public_key_fingerprint))
        old.refresh_from_db()
        self.assertIsNone(old.csr_id)
        self.assertFalse(Bundle.objects.filter(csr=request).exists())
