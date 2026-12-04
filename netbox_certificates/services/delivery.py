"""Bounded retries and PostgreSQL claims for notification delivery."""
from contextlib import contextmanager
import hashlib
import smtplib
import ssl
import time

from django.db import connection, transaction
from urllib3 import exceptions
from .network import DestinationResponseError


@contextmanager
def delivery_claim(rule, channel, finding):
    # Locks are released on commit/rollback or connection loss, with no stale
    # lease. A crash after remote acceptance can still cause at-least-once delivery.
    value = f"ncm:delivery:{rule.pk}:{channel.pk}:{finding.pk}".encode()
    key = int.from_bytes(hashlib.sha256(value).digest()[:8], "big", signed=True)
    with transaction.atomic():
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_try_advisory_xact_lock(%s)", [key])
            acquired = cursor.fetchone()[0]
        yield acquired


def transient(exc):
    if isinstance(exc, DestinationResponseError):
        return exc.status in {408, 429, 500, 502, 503, 504}
    if isinstance(exc, smtplib.SMTPResponseException):
        return 400 <= exc.smtp_code < 500
    if isinstance(exc, (ssl.SSLError, exceptions.SSLError)):
        return False
    return isinstance(exc, (TimeoutError, ConnectionError, smtplib.SMTPServerDisconnected,
                            exceptions.TimeoutError, exceptions.ProtocolError,
                            exceptions.NewConnectionError))


def deliver_with_retries(deliver, channel, rule, finding):
    attempts = min(3, max(1, channel.retry_attempts))
    backoff = min(10, max(0, channel.retry_backoff_seconds))
    for attempt in range(1, attempts+1):
        try:
            deliver(channel, rule, finding)
            return attempt, None
        except Exception as exc:
            if attempt == attempts or not transient(exc):
                from .delivery_errors import diagnostic
                return attempt, diagnostic(exc)
            time.sleep(min(10, backoff * 2**(attempt-1)))
