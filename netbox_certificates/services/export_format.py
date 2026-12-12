"""Validate plugin exports before passing any member to an importer."""
import hashlib
import json
from pathlib import PurePosixPath

from ..version import __version__


class ExportError(ValueError):
    pass


def require_version(document):
    if not isinstance(document, dict) or document.get("plugin_version") != __version__:
        raise ExportError(f"Unsupported export version. Use a NetBox Certificates {__version__} export.")


def validate_archive(members, *, required=False):
    """Validate the version and full file index of a plugin archive, including nested uploads."""
    entries = list(members)
    manifests = [(name, data) for name, data in entries
                 if PurePosixPath(name.replace("\\", "/")).name.lower() == "manifest.json"]
    if not manifests and not required:
        return
    if len(manifests) != 1:
        raise ExportError("Expected a single export manifest.")
    filename, data = manifests[0]
    try:
        manifest = json.loads(data)
    except (ValueError, RecursionError) as exc:
        raise ExportError("Unreadable export manifest.") from exc
    require_version(manifest)
    files = manifest.get("files")
    if (manifest.get("format") != "netbox-certificates-export-manifest"
            or type(manifest.get("manifest_version")) is not int or manifest["manifest_version"] != 1
            or not isinstance(files, list)):
        raise ExportError("Unsupported export format.")
    contents = {name: body for name, body in entries if name != filename}
    if len(contents) != len(entries) - 1:
        raise ExportError("Duplicate archive member.")
    for entry in files:
        path = entry.get("path") if isinstance(entry, dict) else None
        if not isinstance(path, str) or path not in contents:
            raise ExportError("Invalid export file list.")
        if hashlib.sha256(contents.pop(path)).hexdigest() != entry.get("sha256"):
            raise ExportError("An exported file failed its checksum verification.")
    if contents:
        raise ExportError("Archive contains files missing from its manifest.")
