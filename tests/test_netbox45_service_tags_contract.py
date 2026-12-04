from __future__ import annotations

import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODELS_FILE = ROOT / "netbox_certificate_manager" / "operational_models.py"
MIGRATIONS_DIR = ROOT / "netbox_certificate_manager" / "migrations"
EXPECTED_RELATED_NAME = "netbox_certificate_manager_service_tagged+"


class NetBox45ServiceTagsContractTests(unittest.TestCase):
    def test_service_overrides_inherited_tags_with_unique_related_name(self):
        tree = ast.parse(MODELS_FILE.read_text(encoding="utf-8"), filename=str(MODELS_FILE))
        service = next(
            (node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Service"),
            None,
        )
        self.assertIsNotNone(service, "Service model was not found")

        tags_call = None
        for statement in service.body:
            if not isinstance(statement, ast.Assign):
                continue
            if not any(isinstance(target, ast.Name) and target.id == "tags" for target in statement.targets):
                continue
            self.assertIsInstance(statement.value, ast.Call)
            tags_call = statement.value
            break

        self.assertIsNotNone(tags_call, "Service must explicitly override inherited PrimaryModel.tags")
        self.assertIsInstance(tags_call.func, ast.Name)
        self.assertEqual(tags_call.func.id, "TaggableManager")

        keywords = {kw.arg: kw.value for kw in tags_call.keywords if kw.arg is not None}
        self.assertEqual(ast.literal_eval(keywords["related_name"]), EXPECTED_RELATED_NAME)
        self.assertEqual(ast.literal_eval(keywords["through"]), "extras.TaggedItem")

    def test_state_migration_preserves_service_tags_related_name(self):
        text = (MIGRATIONS_DIR / "0001_initial.py").read_text()
        self.assertIn("taggit.managers.TaggableManager", text)
        self.assertIn("extras.TaggedItem", text)
        self.assertIn("CreateModel", text)


if __name__ == "__main__":
    unittest.main()
