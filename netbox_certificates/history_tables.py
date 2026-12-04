"""Configurable columns for permission-scoped operational records."""
from netbox.tables import BaseTable
from .activity import ServiceCheckRecord, PrivateKeyAccessRecord, RevocationCheckRecord, SettingsAuditRecord
from .labels import AcronymTableMixin
from .table_fields import complete_columns


def history_table(model, default_columns):
    meta = type("Meta", (BaseTable.Meta,), {
        "model": model, "fields": default_columns, "default_columns": default_columns,
        "template_name": "inc/table.html", "empty_text": "No activity recorded.",
    })
    return complete_columns(type(model.__name__ + "Table", (AcronymTableMixin, BaseTable), {"Meta": meta}))


HISTORY_TABLES = {
    "service": history_table(ServiceCheckRecord, ("created", "service_name", "url", "result", "duration_ms")),
    "key": history_table(PrivateKeyAccessRecord, ("created", "key_name", "actor", "operation", "result")),
    "revocation": history_table(RevocationCheckRecord, ("created", "certificate_name", "method", "result", "reason")),
    "settings": history_table(SettingsAuditRecord, ("created", "actor", "changed_fields", "result")),
}
