from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class VersionOneFeatureContracts(unittest.TestCase):
    def read(self, relative):
        return (ROOT / relative).read_text(encoding="utf-8")

    def test_service_is_first_class_and_many_to_many(self):
        models = self.read("netbox_certificate_manager/operational_models.py")
        self.assertIn("class Service(RequestedModel, MonitoringModel, PrimaryModel):", models)
        self.assertIn("deployment = models.CharField(", models)
        self.assertNotIn("class Deployment(", models)
        for relation in ("groups", "certificates", "private_keys", "csrs", "bundles"):
            self.assertIn(f"{relation} = models.ManyToManyField(", models)

    def test_service_deployment_allows_presets_and_custom_values(self):
        models = self.read("netbox_certificate_manager/operational_models.py")
        forms = self.read("netbox_certificate_manager/operational_forms.py")
        self.assertIn('default="Generic TLS Endpoint"', models)
        self.assertIn("class DeploymentTextInput", forms)
        self.assertIn('"Nginx"', forms)
        self.assertIn('"Kubernetes Ingress"', forms)
        self.assertIn("custom_deployment = forms.CharField", forms)

    def test_generic_object_links_are_many_object_capable(self):
        models = self.read("netbox_certificate_manager/operational_models.py")
        self.assertIn("class ObjectLink(PrimaryModel):", models)
        self.assertIn("GenericForeignKey", models)
        self.assertIn("source_type = models.ForeignKey(", models)
        self.assertIn("target_type = models.ForeignKey(", models)
        self.assertIn("issubclass(model, NetBoxModel)", models)
        self.assertIn("netbox_certificate_manager_v1_objectlink_unique", models)

    def test_netbox_object_link_extensions_are_registered(self):
        extensions = self.read("netbox_certificate_manager/template_content.py")
        for model in (
            '"dcim.device"',
            '"ipam.ipaddress"',
            '"virtualization.virtualmachine"',
            '"circuits.circuit"',
        ):
            self.assertIn(model, extensions)
        self.assertIn("ObjectLinksExtension", extensions)
        self.assertIn("ServiceAssignmentsExtension", extensions)

    def test_logical_ca_inventory_is_separate_from_ca_certificates(self):
        views = self.read("netbox_certificate_manager/operational_views.py")
        api = self.read("netbox_certificate_manager/api/inventory_views.py")
        self.assertIn('reverse("plugins:netbox_certificate_manager:certificateauthority_list")', views)
        self.assertIn("Certificate.objects.filter(is_ca=True)", api)

    def test_health_engine_covers_requested_problem_classes(self):
        health = self.read("netbox_certificate_manager/services/health.py")
        for code in (
            "CERT_EXPIRED",
            "AMBIGUOUS_ISSUER",
            "INVALID_PARENT_SIGNATURE",
            "CERTIFICATE_CHAIN_LOOP",
            "DUPLICATE_CERTIFICATE",
            "DUPLICATE_PRIVATE_KEY",
            "BUNDLE_PUBLIC_KEY_MISMATCH",
            "SERVICE_NAME_NOT_COVERED",
            "SERVICE_CERTIFICATE_KEY_MISMATCH",
            "PRIVATE_KEY_REUSED_ACROSS_SERVICES",
            "NON_WILDCARD_CERT_REUSED_ACROSS_SERVICES",
            "SINGLE_HOST_CERT_SHARED_ACROSS_SERVICES",
            "CERTIFICATE_SETTINGS_VIOLATION",
        ):
            self.assertIn(code, health)
        self.assertIn("verify_directly_issued_by", health)

    def test_alerts_are_generic_and_secrets_are_encrypted(self):
        models = (ROOT / "netbox_certificate_manager/operational_models.py").read_text()
        encryption = (ROOT / "netbox_certificate_manager/services/encryption.py").read_text()
        for name in ("AlertChannel", "AlertRule", "AlertEvent"):
            self.assertIn("class " + name, models)
        self.assertIn("MultiFernet", encryption)
        self.assertIn("mattermost_token_encrypted", models)

    def test_groups_have_expandable_tree(self):
        template = self.read("netbox_certificate_manager/templates/netbox_certificate_manager/artifactgroup_tree_list.html")
        self.assertIn("groups.js", template)
        # The content replaces generic list filters; head assets may be inherited.
        content = template.split("{% block content %}", 1)[1]
        self.assertNotIn("block.super", content)
        self.assertIn("localStorage", self.read("netbox_certificate_manager/static/netbox_certificate_manager/groups.js"))

    def test_search_indexes_cover_inventory_and_crypto_identifiers(self):
        search = self.read("netbox_certificate_manager/search.py")
        for klass in (
            "ArtifactGroupIndex",
            "ServiceIndex",
            "CertificateIndex",
            "PrivateKeyIndex",
            "CSRIndex",
            "BundleIndex",
            "HealthFindingIndex",
        ):
            self.assertIn(f"class {klass}", search)
        self.assertIn("public_key_fingerprint", search)
        self.assertNotIn("encrypted_material", search)

    def test_migrations_are_present(self):
        migrations = ROOT / "netbox_certificate_manager/migrations"
        self.assertTrue((migrations / "0001_initial.py").exists())
        self.assertFalse(any(migrations.glob("0032*")))


    def test_netbox_45_migration_uses_taggit_manager(self):
        text = (ROOT / "netbox_certificate_manager/migrations/0001_initial.py").read_text()
        self.assertIn("taggit.managers.TaggableManager", text)
        self.assertIn("extras.TaggedItem", text)

    def test_plugin_registers_public_models_at_ready_time(self):
        config = self.read("netbox_certificate_manager/__init__.py")
        self.assertIn("super().ready()", config)
        self.assertNotIn("register_models(", config)

    def test_v1_wrappers_keep_legacy_filter_forms_and_add_relationship_filters(self):
        views = self.read("netbox_certificate_manager/operational_views.py")
        for name in (
            "CertificateListView",
            "PrivateKeyListView",
            "CSRListView",
            "BundleListView",
            "CertificateV1FilterForm",
            "PrivateKeyV1FilterForm",
            "CSRV1FilterForm",
            "BundleV1FilterForm",
        ):
            self.assertIn(f"class {name}", views)

    def test_single_bundle_multifile_export_uses_manifest(self):
        urls = self.read("netbox_certificate_manager/urls.py")
        exporter = self.read("netbox_certificate_manager/bulk_export.py")
        self.assertIn("SingleBundleArchiveExportView.as_view()", urls)
        self.assertIn("class SingleBundleArchiveExportView", exporter)
        self.assertIn('"manifest.json"', exporter)

    def test_object_links_require_public_netbox_models(self):
        models = self.read("netbox_certificate_manager/operational_models.py")
        api = self.read("netbox_certificate_manager/api/inventory_serializers.py")
        self.assertIn("model_is_public(model)", models)
        self.assertIn("model_is_public(model)", api)



if __name__ == "__main__":
    unittest.main()
