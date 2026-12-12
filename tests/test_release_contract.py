from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


class ReleaseContractTests(unittest.TestCase):
    def read(self, relative):
        return (ROOT / relative).read_text(encoding="utf-8")

    def test_release_metadata_matches_version(self):
        import tomllib
        metadata = tomllib.loads(self.read("pyproject.toml"))
        version = metadata["project"]["version"]
        self.assertEqual(metadata["project"]["name"], "netbox-certificates")
        self.assertIn(f'__version__ = "{version}"', self.read("netbox_certificates/version.py"))
        self.assertIn(f'version: {version}', self.read("netbox-plugin.yaml"))

    def test_exact_navigation_groups_and_labels(self):
        nav = self.read("netbox_certificates/navigation.py")
        for label in ("General", "Inventory", "Administration", "Certificate Templates", "Logs"):
            self.assertIn(label, nav)
        for label in ("Operations", "System Information", "Migration Center", "Trust Stores"):
            self.assertNotIn(label, nav)

    def test_canonical_ui_routes(self):
        urls = self.read("netbox_certificates/urls.py")
        self.assertIn('path("dashboard/"', urls)
        self.assertNotIn('path("vault/"', urls)
        self.assertIn('path("alerts/"', urls)
        self.assertIn('path("generate-csr/"', urls)
        self.assertNotIn('path("inventory/"', urls)
        self.assertNotIn('path("expiration-alerts/"', urls)
        self.assertNotIn('name="link_add"', urls)
        self.assertNotIn('name="link_remove"', urls)
        self.assertNotIn("request-certificate", urls.lower())

    def test_models_are_integrated_into_normal_django_model_import(self):
        models = self.read("netbox_certificates/models.py")
        self.assertIn("from .operational_models import", models)
        self.assertIn("CertificateTemplate", models)

    def test_internal_model_visibility(self):
        models = self.read("netbox_certificates/operational_models.py")
        self.assertIn("ArtifactLink._netbox_private = True", models)
        self.assertNotIn("_InternalCertificateAuthority", models)

    def test_graphql_omits_private_key_and_alert_secrets(self):
        graphql = self.read("netbox_certificates/graphql.py")
        self.assertIn("def _safe_fields(model):", graphql)
        self.assertIn('name="NCMPrivateKey"', graphql)
        self.assertIn('name="NCMAlertChannel"', graphql)
        for sensitive_name in (
            '"material"',
            '"encrypted_material"',
            '"smtp_password_encrypted"',
            '"webhook_url_encrypted"',
            '"webhook_headers_encrypted"',
        ):
            self.assertIn(sensitive_name, graphql)
        self.assertIn('if name in _SENSITIVE_FIELD_NAMES', graphql)
        self.assertIn('"encrypted" in name.lower()', graphql)
        self.assertIn('"password" in name.lower()', graphql)
        self.assertNotIn('fields="__all__"', graphql)


    def test_installation_and_compatibility_are_documented(self):
        import tomllib
        readme = self.read("README.md")
        version = tomllib.loads(self.read("pyproject.toml"))["project"]["version"]
        for document in (readme, self.read("UPGRADE.md")):
            self.assertIn(f"netbox-certificates=={version}", document)
            self.assertIn("manage.py collectstatic", document)
            self.assertIn("local_requirements.txt", document)
        for heading in ("Compatibility matrix", "Installation", "Configuration", "Security", "AI Disclosure"):
            self.assertIn(f"## {heading}", readme)
        self.assertIn('PLUGINS_CONFIG["netbox_certificates"]', readme)
        self.assertIn("encryption_key", readme)


if __name__ == "__main__":
    unittest.main()
