"""Mattermost REST posts with concise formatted attachments."""
import re
from urllib.parse import urlsplit
from .encryption import decrypt_text
from .network import request


def escape(value):
    value = str(value or "")[:500].replace("@", "＠")
    return re.sub(r"([\\`*_{}\[\]()<>#!|])", r"\\\1", value)


def payload(channel, event):
    finding = event.get("finding", {})
    obj = event.get("object", {})
    severity = finding.get("severity", "info")
    attachment = {
        "fallback": "NetBox Certificates notification",
        "title": escape(finding.get("summary") or "Test notification"),
        "color": {"critical": "#d63939", "high": "#d63939", "medium": "#f59f00", "warning": "#f59f00"}.get(severity, "#206bc4"),
        "fields": [{"title": "Severity", "value": escape(severity.title()), "short": True}],
        "footer": "NetBox Certificates",
    }
    if obj.get("display"):
        attachment["fields"].append({"title": "Object", "value": escape(obj["display"]), "short": True})
    if finding.get("status"):
        attachment["fields"].append({"title": "Status", "value": escape(finding["status"]), "short": True})
    for name,value in event.get("notification_fields",[])[:8]:
        if value not in (None,""):
            attachment["fields"].append({"title":escape(name),"value":escape(value),"short":True})
    url=obj.get("url","")
    if urlsplit(url).scheme in {"http","https"}:
        attachment["title_link"]=url
    return {"channel_id": channel.mattermost_channel_id, "message": channel.mattermost_mentions or "", "props": {"attachments": [attachment]}}


def send(channel, event):
    parsed = urlsplit(channel.mattermost_url)
    if parsed.scheme != "https" or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("Mattermost requires an HTTPS base URL without credentials.")
    if not re.fullmatch(r"[a-z0-9]{26}", channel.mattermost_channel_id):
        raise ValueError("Invalid Mattermost channel ID.")
    token = decrypt_text(channel.mattermost_token_encrypted)
    if not token:
        raise ValueError("Mattermost token is required.")
    return request("POST", channel.mattermost_url.rstrip("/") + "/api/v4/posts",
        headers={"Authorization": "Bearer " + token}, json_body=payload(channel, event),
        verify=channel.mattermost_ca_bundle or channel.mattermost_verify_tls,
        timeout=channel.mattermost_timeout, max_bytes=65536)
