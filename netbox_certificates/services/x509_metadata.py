"""Sparse, typed, JSON-safe X.509 metadata. Parsing never performs network I/O."""
from datetime import datetime
from enum import Enum
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm


def name_attributes(name):
    return [[{"oid": a.oid.dotted_string, "value": a.value} for a in rdn] for rdn in name.rdns]


def general_name(value):
    raw = value.value
    if isinstance(raw, x509.Name):
        raw = name_attributes(raw)
    elif isinstance(raw, bytes):
        raw = raw.hex()
    else:
        raw = str(raw)
    result = {"type": type(value).__name__, "value": raw}
    if isinstance(value, x509.OtherName):
        result["oid"] = value.type_id.dotted_string
    return result


def safe(value, depth=0):
    if depth > 12:
        return "unsupported nesting"
    if value is None or isinstance(value, (str, bool, int, float)):
        return value
    if isinstance(value, bytes):
        return {"hex": value.hex()}
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, Enum):
        return value.name
    if isinstance(value, x509.ObjectIdentifier):
        return value.dotted_string
    if isinstance(value, x509.Name):
        return name_attributes(value)
    if isinstance(value, x509.GeneralName):
        return general_name(value)
    if hasattr(value, "__iter__"):
        return [safe(v, depth + 1) for v in value]
    result = {}
    for key in dir(value):
        if key.startswith("_") or key in {"public_bytes", "oid"}:
            continue
        try:
            item = getattr(value, key)
        except ValueError:
            continue
        if not callable(item):
            result[key] = safe(item, depth + 1)
    return result


def extract(obj):
    result = {"subject_attributes": name_attributes(obj.subject), "extensions": []}
    oid = obj.signature_algorithm_oid
    result["signature_algorithm"] = {"oid": oid.dotted_string, "name": oid._name}
    algorithm = obj.signature_hash_algorithm
    if algorithm:
        result["signature_hash"] = algorithm.name
    if isinstance(obj, x509.Certificate):
        result.update(version=obj.version.name, issuer_attributes=name_attributes(obj.issuer), self_issued=obj.subject == obj.issuer)
        try:
            obj.verify_directly_issued_by(obj)
            result["self_signed"] = True
        except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm):
            result["self_signed"] = False
    for extension in obj.extensions:
        result["extensions"].append({"oid": extension.oid.dotted_string, "name": extension.oid._name, "critical": extension.critical, "value": safe(extension.value)})
        if isinstance(extension.value, (x509.CRLDistributionPoints, x509.FreshestCRL)):
            key = "crl_urls" if isinstance(extension.value, x509.CRLDistributionPoints) else "delta_crl_urls"
            urls = [n.value for dp in extension.value for n in (dp.full_name or []) if isinstance(n, x509.UniformResourceIdentifier)]
            if urls:
                result[key] = list(dict.fromkeys(urls))
        if isinstance(extension.value, x509.AuthorityInformationAccess):
            for label, method in (("ocsp_urls", x509.AuthorityInformationAccessOID.OCSP), ("issuer_urls", x509.AuthorityInformationAccessOID.CA_ISSUERS)):
                urls = [d.access_location.value for d in extension.value if d.access_method == method and isinstance(d.access_location, x509.UniformResourceIdentifier)]
                if urls:
                    result[label] = list(dict.fromkeys(urls))
    if not result["extensions"]:
        del result["extensions"]
    return result
