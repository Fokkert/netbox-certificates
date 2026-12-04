"""Verify installed artifact names, data inclusion and independent schema."""
from pathlib import Path
import zipfile
import tarfile
import sys

root = Path(__file__).resolve().parents[1]
distribution_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else root / "dist"
for path in distribution_dir.glob("*"):
    if path.suffix == ".whl":
        with zipfile.ZipFile(path) as archive:
            names=archive.namelist()
    elif path.name.endswith(".tar.gz"):
        with tarfile.open(path) as archive:
            names=archive.getnames()
    else:
        continue
    assert any("migrations/0001_initial.py" in n for n in names), "Missing initial migration"
    assert any("templates/netbox_certificate_manager/" in n for n in names), "Missing templates"
    assert any("static/netbox_certificate_manager/" in n for n in names), "Missing static assets"
    assert not any("/.reference/" in n or "/.dev/" in n or "netbox_certificates/" in n for n in names), "Unexpected legacy or development files"
    assert not any(n.endswith(("/services/renewal.py", "/models_v1.py", "/services/secret_v1.py")) for n in names), "Stale build files: clean build/ and rebuild"
    print(f"Validated {path.name}")
for path in (root/"netbox_certificate_manager/migrations").glob("[0-9]*.py"):
    text=path.read_text()
    assert "RunPython" not in text and "netbox_certificates." not in text, "Legacy data transfer is not part of this package"
