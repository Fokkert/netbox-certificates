"""Authenticated encryption shared by material and notification credentials."""
import json
from contextvars import ContextVar
rotation_keys = ContextVar("certificate_rotation_keys", default=())
from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from netbox.plugins import get_plugin_config


class PrivateKeyEncryptionError(ValueError):
    pass


SecretConfigurationError = PrivateKeyEncryptionError


def _fernet():
    active = get_plugin_config("netbox_certificates", "encryption_key")
    previous = rotation_keys.get()
    if not isinstance(previous, (list, tuple)):
        raise PrivateKeyEncryptionError("Previous encryption keys must be a list.")
    try:
        keys = [Fernet(k.encode("ascii") if isinstance(k, str) else k) for k in [active, *previous]]
        return MultiFernet(keys)
    except (ValueError, TypeError, UnicodeError) as exc:
        raise PrivateKeyEncryptionError("Plugin encryption configuration is invalid.") from exc


def encrypt_private_key(data):
    return _fernet().encrypt(data)


def decrypt_private_key(token, *, private_key=None):
    try:
        data = _fernet().decrypt(bytes(token))
    except (InvalidToken, PrivateKeyEncryptionError) as exc:
        if private_key is not None:
            from ..middleware import record_key_access
            record_key_access(private_key, "failed")
        raise PrivateKeyEncryptionError("Unable to decrypt protected material.") from exc
    if private_key is not None:
        from ..middleware import record_key_access
        record_key_access(private_key, "success")
    return data


def rotate_ciphertext(token):
    try:
        rotated = _fernet().rotate(bytes(token))
        if _fernet().decrypt(rotated) != _fernet().decrypt(bytes(token)):
            raise PrivateKeyEncryptionError("Rotation verification failed.")
        return rotated
    except InvalidToken as exc:
        raise PrivateKeyEncryptionError("Unable to rotate protected material.") from exc


def encrypt_secret(value):
    return encrypt_private_key(value.encode("utf-8")) if value else b""


def decrypt_secret(token):
    return decrypt_private_key(token).decode("utf-8") if token else ""


def encrypt_text(value):
    if value in (None, ""):
        return ""
    if not isinstance(value, str):
        value = json.dumps(value, sort_keys=True)
    return encrypt_secret(value).decode("ascii")


def decrypt_text(value, default=""):
    return decrypt_secret(value.encode("ascii")) if value else default


def encrypt_json(value):
    return encrypt_text(json.dumps(value or {}, sort_keys=True))


def decrypt_json(value):
    try:
        parsed = json.loads(decrypt_text(value, default="{}"))
        if not isinstance(parsed, dict):
            raise ValueError()
        return parsed
    except (ValueError, TypeError) as exc:
        raise PrivateKeyEncryptionError("Protected JSON is invalid.") from exc
