"""Shared, escaped HTML and readable text for every certificate email."""

from django.template.loader import render_to_string
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from datetime import datetime
from ..version import __version__


def readable_timestamp(value):
    parsed = value if isinstance(value, datetime) else parse_datetime(str(value))
    if parsed is None:
        return value
    if timezone.is_aware(parsed):
        parsed = timezone.localtime(parsed)
    return parsed.strftime("%Y-%m-%d %H:%M:%S")


def render_notification(subject, payload):
    test = payload.get("type") == "netbox-certificates-alert-test" or payload.get("test", False)
    finding = payload.get("finding", {})
    entries = [{"title": e.get("title", subject), "badge": e.get("badge", ""), "rows": [(k,v) for k,v in e.get("rows", []) if v not in (None, "")]} for e in payload.get("reports", [])]
    if finding:
        entries.append({
            "title": finding.get("summary", subject),
            "badge": "Resolved" if finding.get("status") == "resolved" else finding.get("severity", "Notice").upper(),
            "rows": [("Object", payload.get("object", {}).get("display") or "Unavailable"),
                     ("Object ID", payload.get("object", {}).get("id", "")),
                     ("Rule", payload.get("rule", "")), ("Status", finding.get("status", "")),
                     ("Category", finding.get("category", "")), ("Code", finding.get("code", ""))],
            "details": "",
            "evidence": "",
            "url": payload.get("object",{}).get("url",""),
        })
        entries[-1]["rows"].extend(payload.get("notification_fields",[])[:8])
        entries[-1]["rows"]=[(key,value) for key,value in entries[-1]["rows"] if value not in (None,"")]
    for entry in entries:
        entry["rows"] = [(k, readable_timestamp(v) if k.lower() in {"expires", "expiration", "valid from", "valid to"} else v) for k, v in entry["rows"]]
    # Only fixed colors enter inline styles; notification content remains escaped.
    palette = {"accent": "#166534", "tint": "#edf7ef", "border": "#a7cbb0"}
    entries = [dict(entry, **palette) for entry in entries]
    summary = "Your SMTP configuration successfully delivered this test notification." if test else (
        "A certificate issue has been resolved." if finding.get("status") == "resolved" else
        "")
    context = {"title": "Email delivery test" if test else "Certificate recovery" if finding.get("status") == "resolved" else "Certificate alert",
               "summary": summary, "entries": entries, "channel": payload.get("channel", ""),
               "version": __version__, "generated_at": timezone.now(), "palette": palette}
    lines = [context["title"]] + ([summary] if summary else [])
    if context["channel"]:
        lines.append(f"Channel: {context['channel']}")
    for entry in entries:
        lines.extend(["", str(entry["title"]), str(entry.get("badge", ""))])
        lines.extend(f"{label}: {value}" for label, value in entry.get("rows", []))
        if entry.get("url"):
            lines.append(entry["url"])
        lines.extend(str(entry.get(field, "")) for field in ("details", "evidence"))
    lines.extend(["", f"NetBox Certificates {__version__}", readable_timestamp(context["generated_at"])])
    return "\n".join(lines), render_to_string("netbox_certificates/notification_email.html", context)
