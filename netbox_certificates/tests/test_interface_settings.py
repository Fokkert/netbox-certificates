"""Version 2 configuration and persisted operational controls."""
from types import SimpleNamespace
from unittest.mock import patch
from django.core.exceptions import ImproperlyConfigured
from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from .. import NetBoxCertificatesConfig
from ..operational_models import AlertSettings
from ..services.monitoring_settings import enabled
from ..services.network import policy
from ..services.notification_context import object_url


class InterfaceSettingsTests(TestCase):
    def test_only_encryption_key_is_accepted(self):
        NetBoxCertificatesConfig.validate({"encryption_key": "test"}, "4.7.6")
        for name in ("monitoring", "network_policy", "netbox_url", "previous_encryption_keys"):
            with self.subTest(name=name), self.assertRaises(ImproperlyConfigured):
                NetBoxCertificatesConfig.validate({"encryption_key": "test", name: {}}, "4.7.6")

    def test_ui_network_policy_is_validated_and_used(self):
        user = get_user_model().objects.create_superuser(username="settings-admin", password="test-only")
        self.client.force_login(user)
        url = reverse("plugins:netbox_certificates:settings_category", kwargs={"category": "security"})
        response = self.client.post(url, {"minimum_rsa_bits": 2048, "network_policy": '{"allowed_cidrs": ["not-a-network"]}'})
        self.assertEqual(response.status_code, 200)
        self.assertFalse(AlertSettings.objects.exists())
        response = self.client.post(url, {"minimum_rsa_bits": 2048, "network_policy": '{"allowed_cidrs": ["10.20.30.0/24"]}'})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(policy(), {"allowed_cidrs": ["10.20.30.0/24"]})

    def test_persisted_master_overrides_object_settings(self):
        obj = SimpleNamespace(monitoring_overrides={"chain": "enabled", "crl": "enabled"})
        settings = AlertSettings.objects.create(monitoring_enabled=False, revocation_enabled=True)
        self.assertFalse(enabled(obj, "chain"))
        self.assertFalse(enabled(obj, "crl"))
        settings.monitoring_enabled = True
        settings.save()
        self.assertTrue(enabled(obj, "chain"))
        self.assertTrue(enabled(obj, "crl"))
        settings.revocation_enabled = False
        settings.save()
        self.assertFalse(enabled(obj, "crl"))

    def test_notifications_need_no_configured_url(self):
        obj = SimpleNamespace(get_absolute_url=lambda: "/plugins/certificates/")
        with patch("netbox.context.current_request") as current:
            current.get.return_value = None
            self.assertEqual(object_url(obj), "")
            current.get.return_value = SimpleNamespace(build_absolute_uri=lambda path: "https://netbox.example.test" + path)
            self.assertEqual(object_url(obj), "https://netbox.example.test/plugins/certificates/")

    def test_rotation_command_reads_previous_key_from_file(self):
        import io
        import tempfile
        from pathlib import Path
        from cryptography.fernet import Fernet
        from django.core.management import call_command
        from ..models import PrivateKey
        from ..services.encryption import encrypt_private_key, decrypt_private_key, rotation_keys
        old, new = Fernet.generate_key(), Fernet.generate_key()
        config = {"encryption_key": old}
        with patch("netbox_certificates.services.encryption.get_plugin_config", side_effect=lambda app, key: config.get(key)):
            encrypted = encrypt_private_key(b"synthetic command test")
            obj = PrivateKey.objects.create(name="Rotation test", encrypted_material=encrypted)
            config["encryption_key"] = new
            with tempfile.TemporaryDirectory() as directory:
                previous = Path(directory) / "old-key"
                previous.write_bytes(old)
                call_command("rotate_certificate_encryption", previous_key_file=str(previous), stdout=io.StringIO())
                obj.refresh_from_db()
                self.assertEqual(bytes(obj.encrypted_material), encrypted)
                call_command("rotate_certificate_encryption", previous_key_file=str(previous), apply=True, stdout=io.StringIO())
            self.assertEqual(rotation_keys.get(), ())
            obj.refresh_from_db()
            self.assertEqual(decrypt_private_key(obj.encrypted_material), b"synthetic command test")
