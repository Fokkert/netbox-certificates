"""Merge exported Groups and Services; never guess cross-database PK references."""
import io
import json
import zipfile

from django.core.exceptions import ValidationError
from django.db import DatabaseError, transaction

from ..constants import MAX_UPLOAD_BYTES, MAX_ARCHIVE_FILES, MAX_ARCHIVE_UNCOMPRESSED_BYTES
from ..models import ArtifactGroup
from ..operational_models import Service
from .export_format import ExportError, validate_archive
from .backup import BackupError, require_backup_user
from .portable import FIELDS

MODELS = {"artifactgroup": ArtifactGroup, "service": Service}


def read_metadata(data):
    if len(data) > MAX_UPLOAD_BYTES:
        raise BackupError("Upload exceeds 64 MiB.")
    try:
        if zipfile.is_zipfile(io.BytesIO(data)):
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                members = archive.infolist()
                if len(members) > MAX_ARCHIVE_FILES or sum(item.file_size for item in members) > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
                    raise BackupError("Archive exceeds the file-count or expanded-size limit.")
                files = [(item.filename, archive.read(item)) for item in members if not item.is_dir()]
                validate_archive(files)
                documents = [json.loads(body) for name, body in files if name.endswith(".json") and name.rsplit("/", 1)[-1] != "manifest.json"]
        else:
            documents = [json.loads(data)]
        rows = []
        for document in documents:
            for row in document if isinstance(document, list) else [document]:
                if not isinstance(row, dict):
                    raise BackupError("Invalid object record.")
                if "attributes" in row:
                    # Legacy archives have an envelope. Ignore all identifiers and links.
                    kind = str(row.get("type", "")).removeprefix("netbox_certificates.")
                    attrs = row["attributes"]
                elif len(row) == 1:
                    kind, attrs = next(iter(row.items()))
                else:
                    raise BackupError("Expected one object per record.")
                if kind not in MODELS:
                    if kind in FIELDS:
                        continue
                    raise BackupError("Unsupported object type.")
                if not isinstance(attrs, dict) or not isinstance(attrs.get("name"), str) or not attrs["name"].strip():
                    raise BackupError("An object name is required.")
                if "attributes" not in row and set(attrs) - set(FIELDS[kind]):
                    raise BackupError("Unexpected fields in object record.")
                rows.append((kind, {k: v for k, v in attrs.items() if k in FIELDS[kind]}))
        if not rows:
            raise BackupError("No groups or services were found.")
        return rows
    except ExportError as exc:
        raise BackupError(str(exc)) from exc
    except (ValueError, UnicodeError, zipfile.BadZipFile, RuntimeError, NotImplementedError, RecursionError) as exc:
        if isinstance(exc, BackupError):
            raise
        raise BackupError("Invalid metadata export.") from exc


def import_metadata(data, user, kind=None, *, preview=False):
    require_backup_user(user)
    rows = read_metadata(data)
    rows = [(key, attrs) for key, attrs in rows if kind is None or key == kind]
    if not rows:
        raise BackupError("No objects of the selected type were found.")
    try:
        return _merge(rows, preview)
    except (KeyError, TypeError, ValueError, ValidationError, DatabaseError) as exc:
        if isinstance(exc, BackupError):
            raise
        raise BackupError("Object validation failed. Nothing was imported.") from exc


@transaction.atomic
def _merge(rows, preview):
    seen = set()
    counts = {"create": 0, "update": 0}
    for kind, attrs in rows:
        name = attrs["name"]
        if (kind, name) in seen:
            raise BackupError("Duplicate object name in import.")
        seen.add((kind, name))
        model = MODELS[kind]
        obj = model.objects.select_for_update().filter(name=name).first() or model()
        counts["update" if obj.pk else "create"] += 1
        if obj.pk and kind == "artifactgroup" and attrs.get("group_type", obj.group_type) != obj.group_type:
            raise BackupError("Changing an existing group type during import is not supported.")
        for field in model._meta.concrete_fields:
            if field.name in attrs and not field.is_relation:
                setattr(obj, field.name, field.to_python(attrs[field.name]))
        if kind == "artifactgroup" and obj.group_type == "mixed" and not obj.pk:
            # Only legacy mixed groups may have this reserved type.
            obj.clean_fields()
            obj.validate_unique()
            if not preview:
                obj.save_base(raw=True, force_insert=True)
        else:
            obj.full_clean()
            if not preview:
                obj.save()
    return {"imported": 0 if preview else len(rows), "warnings": [], "counts": counts}
