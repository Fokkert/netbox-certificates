"""Actionable delivery diagnostics without storing exception text or secrets."""
import smtplib
import socket
import ssl


def diagnostic(exc):
    name = type(exc).__name__
    code = getattr(exc, "smtp_code", None)
    code_text = f"SMTP {code}. " if isinstance(code, int) else ""
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        hint = "Authentication rejected. Check the SMTP username/password and whether the server permits SMTP authentication for this account."
    elif isinstance(exc, smtplib.SMTPRecipientsRefused):
        codes = sorted({value[0] for value in exc.recipients.values() if isinstance(value, tuple) and isinstance(value[0], int)})
        code_text = "SMTP " + ", ".join(map(str, codes)) + ". " if codes else ""
        hint = "Recipients rejected. Check recipient addresses and relay permissions."
    elif isinstance(exc, smtplib.SMTPSenderRefused):
        hint = "Sender rejected. Check the From address and the account's permission to send as that address."
    elif isinstance(exc, smtplib.SMTPNotSupportedError):
        hint = "The server does not support a requested SMTP feature. Check STARTTLS and authentication support."
    elif isinstance(exc, ssl.SSLCertVerificationError):
        hint = "TLS certificate verification failed. Check the mail server certificate name, chain and trusted CA certificates."
    elif isinstance(exc, ssl.SSLError):
        hint = "TLS handshake failed. Check STARTTLS versus implicit TLS and the server port (usually 587 versus 465)."
    elif isinstance(exc, socket.gaierror):
        hint = "Hostname resolution failed. Check the hostname and DNS on the NetBox worker."
    elif isinstance(exc, (TimeoutError, socket.timeout)):
        hint = "Connection timed out. Check routing, firewall rules and the destination port from the NetBox worker."
    elif isinstance(exc, ConnectionRefusedError):
        hint = "Connection refused. Check the server address, port and listening service."
    elif isinstance(exc, smtplib.SMTPServerDisconnected):
        hint = "Server disconnected. Check the port, TLS mode and server connection policy."
    elif isinstance(exc, smtplib.SMTPResponseException):
        hint = "SMTP server rejected the request. Check the server logs and mail relay policy."
    elif isinstance(getattr(exc, "status", None), int):
        code_text = f"HTTP {exc.status}. "
        hint = "Destination rejected the request. Check the URL, credentials and server policy."
    else:
        hint = "Delivery failed. Check the selected destination, credentials, connectivity and TLS configuration."
    return f"{name}: {code_text}{hint}"
