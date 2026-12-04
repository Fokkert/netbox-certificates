"""Validate every resolved address and pin connections; never use ambient proxies."""
import ipaddress
import json
import socket
import ssl
import time
import threading
from urllib.parse import urlsplit, urlencode
import urllib3


class _DeadlineConnection:
    def __init__(self, *args, deadline, **kwargs):
        self._deadline = deadline
        self._timer = None
        super().__init__(*args, **kwargs)

    def connect(self):
        super().connect()
        connection = self.sock
        def expire():
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        self._timer = threading.Timer(max(0, self._deadline-time.monotonic()), expire)
        self._timer.daemon = True
        self._timer.start()

    def close(self):
        if self._timer is not None:
            self._timer.cancel()
        super().close()


class DeadlineHTTPConnection(_DeadlineConnection, urllib3.connection.HTTPConnection):
    pass


class DeadlineHTTPSConnection(_DeadlineConnection, urllib3.connection.HTTPSConnection):
    pass


class DestinationDenied(ValueError):
    pass


class DestinationResponseError(DestinationDenied):
    def __init__(self, status):
        self.status = status
        super().__init__(f"Destination returned HTTP {status}.")


def policy():
    from netbox.plugins import get_plugin_config
    return get_plugin_config("netbox_certificate_manager", "network_policy") or {}


def addresses(host, port, *, rules=None):
    rules = policy() if rules is None else rules
    if not host or not isinstance(port, int) or not 1 <= port <= 65535 or "%" in host:
        raise DestinationDenied("Invalid destination.")
    if rules.get("enabled", True) is False:
        raise DestinationDenied("Outbound connections are disabled.")
    if rules.get("allowed_ports") and port not in rules["allowed_ports"]:
        raise DestinationDenied("Destination port is not allowed.")
    if host.lower().rstrip(".") in rules.get("denied_hosts", []):
        raise DestinationDenied("Destination is denied.")
    allowed = [ipaddress.ip_network(v) for v in rules.get("allowed_cidrs", [])]
    denied = [ipaddress.ip_network(v) for v in rules.get("denied_cidrs", [])]
    ips = list(dict.fromkeys(row[4][0] for row in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)))
    if not ips:
        raise DestinationDenied("Destination has no addresses.")
    for raw in ips:
        ip = ipaddress.ip_address(raw)
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved or str(ip) == "100.100.100.200":
            raise DestinationDenied("Sensitive destination is prohibited.")
        if any(ip in net for net in denied):
            raise DestinationDenied("Destination is denied.")
        explicitly_allowed = any(ip in net for net in allowed) or host.lower().rstrip(".") in rules.get("allowed_hosts", [])
        if (allowed or rules.get("allowed_hosts") or not ip.is_global) and not explicitly_allowed:
            raise DestinationDenied("Destination requires an administrator allowlist entry.")
    return ips


def connect(host, port, timeout=5):
    ips = addresses(host, port)
    return socket.create_connection((ips[0], port), timeout=timeout)


def request(method, url, *, headers=None, json_body=None, body=None, params=None, verify=True, timeout=15, max_bytes=8*1024*1024):
    deadline = time.monotonic() + min(timeout, 60)
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or parsed.username or parsed.password or parsed.fragment:
        raise DestinationDenied("Use an HTTP(S) destination without credentials or fragments.")
    rules = policy()
    if parsed.scheme not in rules.get("allowed_schemes", ["http", "https"]):
        raise DestinationDenied("Destination scheme is not allowed.")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    ip = addresses(parsed.hostname, port, rules=rules)[0]
    headers = dict(headers or {})
    if any("\r" in str(k)+str(v) or "\n" in str(k)+str(v) for k,v in headers.items()):
        raise DestinationDenied("Invalid headers.")
    headers["Host"] = parsed.netloc
    path = parsed.path or "/"
    query = parsed.query
    if params:
        query = "&".join(v for v in (query, urlencode(params)) if v)
    if query:
        path += "?" + query
    if json_body is not None:
        body = json.dumps(json_body, default=str).encode()
        headers["Content-Type"] = "application/json"
    options = dict(timeout=urllib3.Timeout(total=min(timeout,60), connect=min(timeout,10)), retries=False, maxsize=1, deadline=deadline)
    if parsed.scheme == "https":
        pool = urllib3.HTTPSConnectionPool(ip, port, server_hostname=parsed.hostname,
            assert_hostname=parsed.hostname if verify else False,
            cert_reqs=ssl.CERT_REQUIRED if verify else ssl.CERT_NONE,
            ca_certs=verify if isinstance(verify,str) else None, **options)
        pool.ConnectionCls = DeadlineHTTPSConnection
    else:
        pool = urllib3.HTTPConnectionPool(ip, port, **options)
        pool.ConnectionCls = DeadlineHTTPConnection
    try:
        response = pool.urlopen(method, path, body=body, headers=headers, redirect=False, preload_content=False)
        try:
            if not 200 <= response.status < 300:
                raise DestinationResponseError(response.status)
            chunks, length = [], 0
            while True:
                if time.monotonic() >= deadline:
                    raise TimeoutError("Response exceeded its time limit.")
                chunk = response.read1(min(65536,max_bytes-length+1),decode_content=False)
                if not chunk:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("Response exceeded its time limit.")
                    return b"".join(chunks)
                length += len(chunk)
                if length > max_bytes:
                    raise DestinationDenied("Response exceeds the size limit.")
                chunks.append(chunk)
        finally:
            response.close()
    finally:
        pool.close()
