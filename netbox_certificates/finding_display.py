"""Permission-aware links and escaped, readable health evidence."""
import json

from django.utils.html import format_html, format_html_join

from .labels import display_label
from .permissions import object_allowed


def finding_object_link(obj, user):
    if obj is None or not object_allowed(user, obj):
        return None
    if callable(getattr(obj, "get_absolute_url", None)):
        return format_html('<a href="{}">{}</a>', obj.get_absolute_url(), obj)
    return str(obj)


def finding_target(finding, user):
    """Show a stable reference without revealing the identity of a hidden object."""
    obj = finding.affected_object
    link = finding_object_link(obj, user)
    if link is None:
        if obj is None and user.is_superuser:
            kind = display_label(finding.object_type.model.replace("_", " ").title())
            return f"{kind} #{finding.object_id} (unavailable)"
        return "Unavailable"
    kind = display_label(str(obj._meta.verbose_name).title())
    return format_html('{} <span class="text-secondary ms-1">{} #{}</span>', link, kind, obj.pk)


def finding_data_display(value):
    if not value:
        return None
    if isinstance(value, dict):
        return format_html_join("", '<div><strong>{}:</strong> {}</div>', (
            (display_label(str(key).replace("_", " ").capitalize()),
             json.dumps(item, ensure_ascii=False, default=str) if isinstance(item, (dict, list)) else str(item))
            for key, item in value.items()
        ))
    return str(value)
