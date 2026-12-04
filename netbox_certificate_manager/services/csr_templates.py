"""Templates are optional defaults, never issuance or compliance policies."""
from django.core.exceptions import ValidationError

ALLOWED = frozenset({"common_name", "organization", "organizational_unit", "country", "state", "locality", "email", "sans", "key_algorithm", "rsa_bits", "ec_curve", "signature_hash", "rsa_signature", "request_ca", "path_length", "street_address", "postal_code", "subject_serial_number", "ku_digital_signature", "ku_content_commitment", "ku_key_encipherment", "ku_data_encipherment", "ku_key_agreement", "ku_key_cert_sign", "ku_crl_sign", "eku_server_auth", "eku_client_auth", "eku_code_signing", "eku_email_protection", "eku_time_stamping", "eku_ocsp_signing"})


def validate_defaults(values):
    if not isinstance(values, dict) or set(values) - ALLOWED:
        raise ValidationError({"defaults": "Only supported CSR defaults are allowed."})
    if any(not isinstance(v, (str, int, list, dict, bool)) for v in values.values()):
        raise ValidationError({"defaults": "Invalid template value."})
    if "country" in values and len(values["country"]) != 2:
        raise ValidationError({"defaults": "Country must be a two-letter code."})
    if values.get("rsa_bits") and int(values["rsa_bits"]) not in (2048, 3072, 4096, 8192):
        raise ValidationError({"defaults": "Unsupported RSA key size."})


def resolve_defaults(global_defaults, template=None, overrides=None, existing_key=None):
    result = dict(global_defaults)
    if template:
        validate_defaults(template.defaults)
        result.update(template.defaults)
    result.update(overrides or {})
    if existing_key:
        for field in ("key_type", "key_size", "curve"):
            result[field] = getattr(existing_key, field)
    return result
