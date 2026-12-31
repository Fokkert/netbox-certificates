"""Present the public X.509 data stored at import without parsing key material."""
import re

from .labels import display_label

NAMES = {
    "2.5.29.14": "Subject key identifier", "2.5.29.15": "Key usage",
    "2.5.29.17": "Subject alternative names", "2.5.29.18": "Issuer alternative names",
    "2.5.29.19": "Basic constraints", "2.5.29.30": "Name constraints",
    "2.5.29.31": "CRL distribution points", "2.5.29.32": "Certificate policies",
    "2.5.29.35": "Authority key identifier", "2.5.29.37": "Extended key usage",
    "1.3.6.1.5.5.7.1.1": "Authority information access",
}
LABELS = {
    "DNSName": "DNS name", "IPAddress": "IP address", "RFC822Name": "Email",
    "UniformResourceIdentifier": "URI", "DirectoryName": "Directory name",
    "RegisteredID": "Registered ID", "ca": "Certificate authority", "path_length": "Path length",
    "key_identifier": "Key identifier", "crl_sign": "CRL signing", "key_cert_sign": "Certificate signing",
}
PURPOSES = {
    "1.3.6.1.5.5.7.3.1": "TLS server authentication", "1.3.6.1.5.5.7.3.2": "TLS client authentication",
    "1.3.6.1.5.5.7.3.3": "Code signing", "1.3.6.1.5.5.7.3.4": "Email protection",
    "1.3.6.1.5.5.7.3.8": "Time stamping", "1.3.6.1.5.5.7.3.9": "OCSP signing",
    "1.3.6.1.5.5.7.48.1": "OCSP", "1.3.6.1.5.5.7.48.2": "CA issuers",
}


def label(key):
    words = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", key).replace("_", " ")
    return LABELS.get(key, display_label(words[:1].upper() + words[1:]))


def rows(value, path=()):
    if isinstance(value, dict):
        if set(value) == {"hex"}:
            yield (" / ".join(path) or "Hex", value["hex"], True)
        elif "type" in value and "value" in value:
            kind = label(str(value["type"]))
            if "oid" in value:
                kind += f" ({value['oid']})"
            yield from rows(value["value"], (*path, kind))
        else:
            for key, child in value.items():
                if key == "digest" and value.get("key_identifier") == child:
                    continue
                if child is None and (key != "path_length" or not value.get("ca")):
                    continue
                yield from rows("No limit" if child is None else child, (*path, label(key)))
    elif isinstance(value, list):
        for index, item in enumerate(value, 1):
            numbered = isinstance(item, (list, dict)) and "type" not in item and len(value) > 1
            yield from rows(item, (*path, str(index)) if numbered else path)
    elif value is not None:
        text = ("Yes" if value else "No") if isinstance(value, bool) else str(value)
        if text in PURPOSES:
            text = f"{PURPOSES[text]} ({text})"
        yield (" / ".join(path) or "Value", text, False)


def extension_groups(metadata):
    for extension in (metadata or {}).get("extensions", []):
        oid = extension.get("oid", "")
        values = list(rows(extension.get("value")))
        if oid == "2.5.29.15":
            # List enabled key usages first so they stay visible in the collapsed row.
            values.sort(key=lambda row: row[1] == "No")
        yield {
            "name": NAMES.get(oid, label(extension.get("name") or "Unknown extension")),
            "oid": oid, "critical": extension.get("critical"),
            "rows": values[:3], "additional": values[3:],
        }
