"""Bounded display fields shared by email and Mattermost renderers."""
from urllib.parse import urljoin, urlsplit


def object_url(obj):
    from netbox.plugins import get_plugin_config
    base = get_plugin_config("netbox_certificate_manager", "netbox_url") or ""
    parsed = urlsplit(base)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        return ""
    return urljoin(base.rstrip("/")+"/", obj.get_absolute_url())


def fields(obj, finding):
    values=[]
    if getattr(obj,"valid_to",None):
        values.append(("Expires",obj.valid_to.isoformat()))
        from .expiry import remaining_days
        values.append(("Days remaining",str(remaining_days(obj))))
    evidence=finding.evidence or {}
    for key,label in (("url","Endpoint"),("reason","Reason"),("method","Method")):
        value=evidence.get(key)
        if isinstance(value,(str,int,float)) and value != "":
            values.append((label,str(value)[:500]))
    return values
