"""Reject incompatible migration history before any new schema writes."""
from pathlib import Path
from django.core.checks import Error, register
from django.db import connection
from django.db.migrations.recorder import MigrationRecorder


@register()
def schema_check(app_configs, **kwargs):
    recorder = MigrationRecorder(connection)
    if not recorder.has_table():
        return []
    names = {path.stem for path in (Path(__file__).parent / "migrations").glob("[0-9]*.py")}
    applied = {name for app, name in recorder.applied_migrations() if app == "netbox_certificates"}
    if applied - names:
        return [Error("The database contains an incompatible certificate schema.",
            hint="Do not fake migrations. Verify the installed package and restore a compatible database backup.",
            id="netbox_certificates.E001")]
    return []
