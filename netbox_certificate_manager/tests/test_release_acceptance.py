"""Cross-connection and disabled-work regressions for the independent plugin."""
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import patch

from django.apps import apps
from django.db import connections
from django.test import TestCase, TransactionTestCase
from django.urls import reverse
from django.utils import timezone

from ..models import Certificate
from ..operational_models import AlertSettings
from ..services.delivery import delivery_claim
from ..services.health import _certificate_findings
from ..services.monitoring_settings import CHECKS, enabled, monitoring_snapshot


class MonitoringAcceptanceTests(TestCase):
    def test_findings_and_links_do_not_disclose_restricted_endpoints(self):
        from django.contrib.auth import get_user_model
        from django.contrib.contenttypes.models import ContentType
        from users.models import ObjectPermission
        from ..operational_models import HealthFinding, ObjectLink
        from ..services.health import _finding
        user = get_user_model().objects.create_user(username="scoped-finding-reader")
        visible, hidden = [Certificate.objects.create(name=name, fingerprint_sha256=name[0]*64) for name in ("Visible", "Hidden")]
        certificate_type = ContentType.objects.get_for_model(Certificate)
        visible_finding = _finding("CERT_EXPIRED", "validity", "critical", visible, "Visible expiry")
        _finding("CERT_EXPIRED", "validity", "critical", hidden, "Hidden expiry")
        ObjectLink.objects.create(source_type=certificate_type, source_object_id=visible.pk,
            target_type=certificate_type, target_object_id=hidden.pk)
        for model, constraints in ((Certificate, {"pk":visible.pk}), (HealthFinding, None), (ObjectLink, None)):
            permission = ObjectPermission.objects.create(name=model.__name__, actions=["view"], constraints=constraints)
            permission.object_types.add(ContentType.objects.get_for_model(model))
            user.object_permissions.add(permission)
        self.assertEqual(list(HealthFinding.objects.restrict(user, "view").values_list("pk", flat=True)), [visible_finding.pk])
        self.assertFalse(ObjectLink.objects.restrict(user, "view").exists())
        self.client.force_login(user)
        response = self.client.get("/api/plugins/certificates/health-findings/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["count"], 1)
        self.assertNotContains(response, "Hidden expiry")

    def test_findings_count_observations_and_failed_delivery_stops_until_reconfigured(self):
        from ..services.health import _finding
        from ..services.alerts import _failed_event_blocked
        from ..operational_models import AlertChannel, AlertRule, AlertEvent
        cert = Certificate.objects.create(name="Observation")
        finding = _finding("CERT_EXPIRED", "validity", "critical", cert, "Expired")
        again = _finding("CERT_EXPIRED", "validity", "critical", cert, "Expired")
        self.assertEqual(finding.pk, again.pk)
        self.assertEqual(again.occurrence_count, 2)
        channel = AlertChannel.objects.create(name="Disabled destination", channel_type="webhook")
        rule = AlertRule.objects.create(name="Delivery rule")
        AlertEvent.objects.create(rule=rule, channel=channel, finding=finding, status="failed",
            error="DestinationDenied: blocked", payload_summary={"finding_status":finding.status})
        self.assertTrue(_failed_event_blocked(rule, channel, finding))
        channel.save()
        self.assertFalse(_failed_event_blocked(rule, channel, finding))

    def test_graphql_schema_builds_and_queries_independent_inventory(self):
        from django.contrib.auth import get_user_model
        from netbox.graphql.schema import schema
        from strawberry.django.context import StrawberryDjangoContext
        user = get_user_model().objects.create_superuser(username="graphql-review", password="test-only")
        Certificate.objects.create(name="GraphQL certificate")
        context = StrawberryDjangoContext(request=SimpleNamespace(user=user), response=None)
        result = schema.execute_sync("{ ncm_certificate_list { id name } }", context_value=context)
        self.assertIsNone(result.errors)
        self.assertEqual(result.data["ncm_certificate_list"][0]["name"], "GraphQL certificate")
        user.is_superuser = False
        user.save()
        result = schema.execute_sync("{ ncm_certificate_list { id name } }", context_value=context)
        self.assertIsNone(result.errors)
        self.assertEqual(result.data["ncm_certificate_list"], [])

    def test_disabled_certificate_checks_do_no_queries_or_signature_work(self):
        cert = Certificate(name="Disabled", monitoring_overrides={name: "disabled" for name in CHECKS})
        AlertSettings.objects.create()
        @monitoring_snapshot
        def evaluate():
            with self.assertNumQueries(0), patch("netbox_certificate_manager.services.health._verify_parent_signature") as verify:
                _certificate_findings(cert, timezone.now())
                verify.assert_not_called()
        evaluate()

    def test_scan_settings_are_loaded_once_and_then_invalidated(self):
        settings = AlertSettings.objects.create(monitoring_defaults={"chain": False})
        cert = Certificate(name="Settings snapshot")
        @monitoring_snapshot
        def evaluate():
            return [enabled(cert, "chain") for _ in range(100)]
        with self.assertNumQueries(1):
            self.assertEqual(evaluate(), [False] * 100)
        settings.monitoring_defaults = {"chain": True}
        settings.save()
        self.assertTrue(enabled(cert, "chain"))

    def test_coexisting_app_namespaces_and_tables_are_distinct(self):
        if not apps.is_installed("netbox_certificates"):
            self.skipTest("Legacy coexistence is exercised in the dedicated NetBox 4.5.9 CI job.")
        old = apps.get_model("netbox_certificates", "Certificate")
        self.assertNotEqual(old._meta.db_table, Certificate._meta.db_table)
        self.assertNotEqual(reverse("plugins:netbox_certificates:certificate_list"), reverse("plugins:netbox_certificate_manager:certificate_list"))
        before = old.objects.count()
        Certificate.objects.create(name="Independent new inventory")
        self.assertEqual(old.objects.count(), before)
        self.assertEqual(Certificate.objects.count(), 1)


class ConcurrentDeliveryTests(TransactionTestCase):
    def test_concurrent_shared_key_reconciliation_preserves_both_certificates(self):
        from ..models import PrivateKey, Bundle
        from ..services.linker import ensure_automatic_bundle
        key = PrivateKey.objects.create(name="Shared test key", public_key_fingerprint="a"*64, encrypted_material=b"synthetic-test-only")
        certs = [Certificate.objects.create(name="Certificate " + str(i), fingerprint_sha256=str(i)*64,
            public_key_fingerprint=key.public_key_fingerprint) for i in (1, 2)]
        def reconcile(pk):
            try:
                return ensure_automatic_bundle(Certificate.objects.get(pk=pk)).pk
            finally:
                connections.close_all()
        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [executor.submit(reconcile, cert.pk) for cert in certs]
            ids = [future.result(timeout=30) for future in futures]
        self.assertEqual(len(set(ids)), 2)
        self.assertEqual(set(Bundle.objects.values_list("certificate_id", flat=True)), {cert.pk for cert in certs})
        self.assertEqual(set(Bundle.objects.values_list("private_key_id", flat=True)), {key.pk})

    def test_second_connection_cannot_claim_active_delivery_and_can_retry_after_commit(self):
        scope = SimpleNamespace(pk=919191)
        def claim_in_other_connection():
            try:
                with delivery_claim(scope, scope, scope) as acquired:
                    return acquired
            finally:
                connections.close_all()
        with ThreadPoolExecutor(max_workers=1) as executor:
            with delivery_claim(scope, scope, scope) as acquired:
                self.assertTrue(acquired)
                self.assertFalse(executor.submit(claim_in_other_connection).result(timeout=10))
            self.assertTrue(executor.submit(claim_in_other_connection).result(timeout=10))
