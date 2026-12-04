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
        self.assertIn(f'__version__ = "{version}"', self.read("netbox_certificate_manager/version.py"))
        self.assertIn(f'version: {version}', self.read("netbox-plugin.yaml"))

    def test_exact_navigation_groups_and_labels(self):
        nav = self.read("netbox_certificate_manager/navigation.py")
        for label in ("General", "Inventory", "Activity", "Administration", "Certificate Templates", "Revocation Checks"):
            self.assertIn(label, nav)
        for label in ("Operations", "System Information", "Migration Center", "Trust Stores"):
            self.assertNotIn(label, nav)

    def test_breaking_ui_routes_do_not_keep_legacy_aliases(self):
        urls = self.read("netbox_certificate_manager/urls.py")
        self.assertIn('path("dashboard/"', urls)
        self.assertNotIn('path("vault/"', urls)
        self.assertIn('path("alerts/"', urls)
        self.assertIn('path("generate-csr/"', urls)
        self.assertNotIn('path("inventory/"', urls)
        self.assertNotIn('path("expiration-alerts/"', urls)
        self.assertNotIn('name="link_add"', urls)
        self.assertNotIn('name="link_remove"', urls)
        self.assertNotIn("LegacyRedirect", urls)
        self.assertNotIn("request-certificate", urls.lower())

    def test_models_are_integrated_into_normal_django_model_import(self):
        models = self.read("netbox_certificate_manager/models.py")
        self.assertIn("from .models_v1 import", models)
        self.assertIn("CertificateTemplate", models)
        self.assertNotIn("netbox_certificates.", models)

    def test_old_public_models_are_private_in_1_0(self):
        models = self.read("netbox_certificate_manager/models_v1.py")
        self.assertIn("ArtifactLink._netbox_private = True", models)
        self.assertNotIn("_InternalCertificateAuthority", models)

    def test_graphql_omits_private_key_and_alert_secrets(self):
        graphql = self.read("netbox_certificate_manager/graphql.py")
        self.assertIn("def _safe_fields(model):", graphql)
        self.assertIn("@strawberry_django.type(PrivateKey, fields=_safe_fields(PrivateKey))", graphql)
        self.assertIn("@strawberry_django.type(AlertChannel, fields=_safe_fields(AlertChannel))", graphql)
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


    def test_upgrade_docs_map_replaced_public_interfaces(self):
        readme = self.read("README.md")
        upgrade = self.read("UPGRADE.md")
        self.assertIn("NetBox Certificates", readme)
        self.assertIn("## API and URL changes", upgrade)
        self.assertIn("/inventory/", upgrade)
        self.assertIn("/vault/", upgrade)
        self.assertIn("object-links/", upgrade)


    def test_readme_is_product_focused(self):
        readme = self.read("README.md")
        for heading in (
            "## Features",
            "## Services",
            "## Health findings",
            "## Installation",
            "## Security",
        ):
            self.assertIn(heading, readme)
        self.assertIn("NetBox Certificates", readme)
        self.assertIn("netbox-certificates==1.9.2", readme)



if __name__ == "__main__":
    unittest.main()
