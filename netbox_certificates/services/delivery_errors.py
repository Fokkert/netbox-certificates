"""Actionable delivery diagnostics without storing exception text or secrets."""
import errno
import re
import smtplib
import socket
import ssl

from .network import DestinationDenied, DestinationResponseError
from .encryption import PrivateKeyEncryptionError


class DeliveryConfigurationError(ValueError):
    """Only for fixed, operator-facing messages. Never pass user or server text."""


def smtp_context(channel):
    mode = "implicit TLS" if channel.smtp_use_ssl else "STARTTLS" if channel.smtp_use_tls else "no TLS"
    host = channel.smtp_host
    if not re.fullmatch(r"[a-zA-Z0-9.:-]{1,255}", host):
        host = "configured server"
    if ":" in host:
        host = f"[{host}]"
    return f"{host}:{channel.smtp_port} ({mode})"


def enhanced_status(reply):
    # SMTP replies may echo addresses, credentials and message bodies. Only keep the status.
    if isinstance(reply, bytes):
        match = re.match(rb"([245]\.\d{1,3}\.\d{1,3})(?:\s|$)", reply.strip())
        if match:
            return match.group(1).decode("ascii")
    return ""


def delivery_cause(exc):
    seen = set()
    while id(exc) not in seen:
        seen.add(id(exc))
        if isinstance(exc, (smtplib.SMTPResponseException, smtplib.SMTPRecipientsRefused,
                            ssl.SSLError, DestinationDenied, PrivateKeyEncryptionError, DeliveryConfigurationError)):
            break
        cause = exc.__cause__ or (None if exc.__suppress_context__ else exc.__context__)
        if not isinstance(cause, Exception) or cause is exc:
            break
        exc = cause
    return exc


def diagnostic(exc):
    context = getattr(exc, "smtp_context", "")
    stage = getattr(exc, "smtp_stage", "")
    exc = delivery_cause(exc)
    if isinstance(exc, socket.gaierror):
        stage = "DNS lookup"
    elif isinstance(exc, smtplib.SMTPSenderRefused):
        stage = "sender validation"
    elif isinstance(exc, smtplib.SMTPRecipientsRefused):
        stage = "recipient validation"
    elif isinstance(exc, smtplib.SMTPDataError):
        stage = "message data"
    details = " / ".join(part for part in (context, stage) if part)
    if details:
        details += ". "
    name = type(exc).__name__
    code = getattr(exc, "smtp_code", None)
    code_text = f"SMTP {code}. " if isinstance(code, int) else ""
    enhanced = enhanced_status(getattr(exc, "smtp_error", None))
    if enhanced:
        code_text += f"Status {enhanced}. "
    if isinstance(exc, DeliveryConfigurationError):
        hint = str(exc)
    elif isinstance(exc, PrivateKeyEncryptionError):
        hint = "Could not decrypt saved credentials. Check the plugin encryption key and re-enter the channel secret."
    elif isinstance(exc, smtplib.SMTPAuthenticationError):
        hint = "Authentication rejected. Check the SMTP username/password and whether the server permits SMTP authentication for this account."
    elif isinstance(exc, smtplib.SMTPRecipientsRefused):
        codes = sorted({value[0] for value in exc.recipients.values() if isinstance(value, tuple) and isinstance(value[0], int)})
        code_text = "SMTP " + ", ".join(map(str, codes)) + ". " if codes else ""
        statuses = sorted({enhanced_status(value[1]) for value in exc.recipients.values()
                           if isinstance(value, tuple) and len(value) > 1} - {""})
        if statuses:
            code_text += "Status " + ", ".join(statuses) + ". "
        hint = "Recipients rejected. Check recipient addresses and relay permissions."
    elif isinstance(exc, smtplib.SMTPSenderRefused):
        hint = "Sender rejected. Check the From address and the account's permission to send as that address."
    elif isinstance(exc, smtplib.SMTPNotSupportedError):
        hint = "The server does not support a requested SMTP feature. Check STARTTLS and authentication support."
    elif isinstance(exc, ssl.SSLCertVerificationError):
        verify_code = getattr(exc, "verify_code", None)
        reasons = {9: "Certificate is not yet valid", 10: "Certificate has expired",
                   18: "Self-signed certificate", 19: "Self-signed certificate in chain",
                   20: "Local issuer unavailable", 21: "Unable to verify the first certificate",
                   62: "Hostname mismatch", 64: "IP address mismatch"}
        if isinstance(verify_code, int):
            code_text += f"X.509 {verify_code} ({reasons.get(verify_code, 'untrusted certificate')}). "
        hint = "TLS certificate verification failed. Check the mail server certificate name, chain and trusted CA certificates."
    elif isinstance(exc, ssl.SSLError):
        if re.fullmatch(r"[A-Z0-9_]{1,80}", str(getattr(exc, "reason", ""))):
            code_text += f"{exc.reason}. "
        hint = "TLS handshake failed. Check STARTTLS versus implicit TLS and the server port (usually 587 versus 465)."
    elif isinstance(exc, socket.gaierror):
        dns_code = next((name for name in dir(socket) if name.startswith("EAI_") and getattr(socket, name) == exc.errno), "")
        if dns_code:
            code_text += f"{dns_code}. "
        hint = "Hostname resolution failed. Check the hostname and DNS on the NetBox worker."
    elif isinstance(exc, (TimeoutError, socket.timeout)):
        hint = "Connection timed out. Check routing, firewall rules and the destination port from the NetBox worker."
    elif isinstance(exc, ConnectionRefusedError):
        hint = "Connection refused. Check the server address, port and listening service."
    elif isinstance(exc, smtplib.SMTPServerDisconnected):
        hint = "Server disconnected. Check the port, TLS mode and server connection policy."
    elif isinstance(exc, smtplib.SMTPResponseException):
        hint = "SMTP server rejected the request. Check the server logs and mail relay policy."
    elif isinstance(exc, DestinationDenied) and not isinstance(exc, DestinationResponseError):
        hint = "Destination validation failed. Check the hostname, port and returned DNS addresses for prohibited targets."
    elif isinstance(exc, ConnectionResetError):
        hint = "The peer reset the connection. Check TLS mode and the server connection policy."
    elif isinstance(exc, OSError) and exc.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH):
        hint = "No route to the destination. Check network access from the NetBox host or worker."
    elif isinstance(getattr(exc, "status", None), int):
        code_text = f"HTTP {exc.status}. "
        hint = "Destination rejected the request. Check the URL, credentials and server policy."
    else:
        hint = "Delivery failed. Check the selected destination, credentials, connectivity and TLS configuration."
    if isinstance(exc, OSError) and not isinstance(exc, (smtplib.SMTPException, ssl.SSLError, socket.gaierror)):
        if exc.errno in errno.errorcode:
            code_text += f"{errno.errorcode[exc.errno]} ({exc.errno}). "
    return f"{name}: {details}{code_text}{hint}"
