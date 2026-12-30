"""Mattermost REST posts with concise formatted attachments."""
import re
from urllib.parse import urlsplit

from ..finding_catalog import FINDING_LABELS
from .encryption import decrypt_text
from .network import request


def escape(value):
    value = " ".join(str(value or "").splitlines())[:500].replace("@", "＠")
    return re.sub(r"([\\`*_{}\[\]()<>#!|])", r"\\\1", value)


def payload(channel, event):
    finding = event.get("finding", {})
    obj = event.get("object", {})
    severity = finding.get("severity", "info")
    resolved = finding.get("status") == "resolved"
    condition = FINDING_LABELS.get(finding.get("code"), finding.get("summary") or "Test notification")
    status = "Recovered" if resolved else severity.title()
    title = f"{status} · {escape(condition)}" if finding else "NetBox Certificates · Test notification"
    colors = {"critical": "#d63939", "high": "#d63939", "medium": "#f59f00", "warning": "#f59f00"}
    fields = []
    if obj.get("display"):
        fields.append(("Object", obj["display"]))
    if event.get("rule"):
        fields.append(("Rule", event["rule"]))
    if finding and not resolved:
        fields.append(("Status", finding.get("status", "active").title()))
        fields.extend(event.get("notification_fields", [])[:8])
    attachment = {
        "fallback": f"{title} · {escape(obj.get('display') or channel.name)}",
        "title": title,
        "color": "#2fb344" if resolved else colors.get(severity, "#206bc4"),
        "fields": [
            {"title": escape(name), "value": escape(value), "short": name not in ("Endpoint", "Reason")}
            for name, value in fields if value not in (None, "")
        ],
        "footer": "NetBox Certificates",
    }
    if resolved:
        attachment["text"] = "This finding has been resolved."
    elif not finding:
        attachment["text"] = f"Delivery to {escape(channel.name)} is configured."
    elif finding.get("summary") and condition != finding["summary"]:
        attachment["text"] = escape(finding["summary"])
    url = obj.get("url", "")
    parsed = urlsplit(url)
    if parsed.scheme in {"http", "https"} and parsed.hostname and not parsed.username and not parsed.password:
        attachment["title_link"] = url
    return {
        "channel_id": channel.mattermost_channel_id,
        "message": channel.mattermost_mentions if finding else "",
        "props": {"attachments": [attachment]},
    }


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
