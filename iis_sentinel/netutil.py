"""Low-level network helpers shared by the detectors.

The NemesIIS (CVE-2026-142748) detector speaks raw HTTP/1.1 over a socket
(optionally TLS); the IIS2BLEED (CVE-2026-145705) detector needs HTTP/2 and
lives in its own module. These helpers cover the HTTP/1.1 and TLS plumbing.
"""
from __future__ import annotations

import socket
import ssl
from typing import Tuple


def tcp_open(host: str, port: int, timeout: float = 3.0) -> bool:
    """Return True if a TCP connection to host:port succeeds."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _tls_context(insecure: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def raw_send(
    host: str,
    port: int,
    tls: bool,
    request: bytes,
    timeout: float,
    insecure: bool = False,
) -> bytes:
    """Send a raw HTTP/1.1 request and read the whole response until EOF or the
    socket timeout fires. The request is expected to carry `Connection: close`.

    Mirrors the transport used by the upstream NemesIIS proof-of-concept
    (dinosn/CVE-2026-142748, MIT).
    """
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        if tls:
            sock = _tls_context(insecure).wrap_socket(sock, server_hostname=host)
        sock.settimeout(timeout)
        sock.sendall(request)
        chunks = []
        while True:
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        try:
            sock.close()
        except OSError:
            pass


def split_response(raw: bytes) -> Tuple[bytes, bytes]:
    """Split a raw HTTP response into (head, body)."""
    head, _, body = raw.partition(b"\r\n\r\n")
    return head, body


def status_code(head: bytes) -> int:
    """Parse the numeric status from an HTTP response head; -1 if unparseable."""
    try:
        parts = head.split(b"\r\n", 1)[0].split(b" ")
        return int(parts[1])
    except (IndexError, ValueError):
        return -1


def dechunk(body: bytes) -> bytes:
    """Decode a chunked transfer-encoded body. Returns the body unchanged if it
    does not parse as chunked (adapted from dinosn/CVE-2026-142748, MIT)."""
    out, rest = b"", body
    while rest:
        line, _, rest = rest.partition(b"\r\n")
        try:
            size = int(line.split(b";", 1)[0], 16)
        except ValueError:
            return body
        if size == 0:
            return out
        out += rest[:size]
        rest = rest[size + 2:]
    return out


def is_chunked(head: bytes) -> bool:
    return b"transfer-encoding: chunked" in head.lower()


# Common web ports for the "web" preset and the broadened default sweep.
DEFAULT_WEB_PORTS = (80, 443, 8080, 8443, 8000, 8008, 8081, 8888, 9080, 9443, 7001, 5985, 5986)

# Ports that are usually plaintext HTTP — probe HTTP first on these to avoid a
# wasted TLS handshake (which can stall to the timeout against a plain server).
_PLAINTEXT_HINT = {80, 8080, 8000, 8008, 8081, 8888, 8880, 9080, 5985}


def parse_ports(spec):
    """Parse a --ports spec into a sorted unique list. Accepts comma lists,
    ranges ('8000-8100'), and the presets 'web' and 'all'. None -> None."""
    if spec is None:
        return None
    spec = str(spec).strip().lower()
    if spec == "web":
        return list(DEFAULT_WEB_PORTS)
    if spec == "all":
        return list(range(1, 65536))
    out = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            out.extend(range(int(a), int(b) + 1))
        else:
            out.append(int(part))
    return sorted(set(out))


def _probe_tls(host, port, timeout):
    """Return ('https', connected) if the port completes a TLS handshake.
    Certificate validity is ignored — this only fingerprints the protocol."""
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
    except OSError:
        return None, False
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.set_alpn_protocols(["h2", "http/1.1"])
        except NotImplementedError:
            pass
        raw.settimeout(timeout)
        ctx.wrap_socket(raw, server_hostname=host).close()
        return "https", True
    except ssl.SSLError:
        return None, True       # connected, but not TLS
    except OSError:
        return None, True
    finally:
        try:
            raw.close()
        except OSError:
            pass


def _probe_http(host, port, timeout):
    """Return ('http', connected) if the port answers with an HTTP response."""
    try:
        s = socket.create_connection((host, port), timeout=timeout)
    except OSError:
        return None, False
    try:
        s.settimeout(timeout)
        req = ("GET / HTTP/1.0\r\nHost: " + host + "\r\n"
               "User-Agent: iis-sentinel\r\nConnection: close\r\n\r\n")
        s.sendall(req.encode("ascii", "ignore"))
        data = s.recv(128)
        return ("http", True) if b"HTTP/" in data else (None, True)
    except OSError:
        return None, True
    finally:
        try:
            s.close()
        except OSError:
            pass


def detect_web(host: str, port: int, timeout: float = 3.0):
    """nmap-style service detection: return 'https', 'http', or None for a port.

    Probes the likely protocol first (by port hint). If the port is not open
    (connect refused/timed out) it returns None after a single attempt, so
    closed ports cost no more than the old TCP preflight."""
    order = ("http", "tls") if port in _PLAINTEXT_HINT else ("tls", "http")
    probe = {"tls": _probe_tls, "http": _probe_http}
    res, connected = probe[order[0]](host, port, timeout)
    if res:
        return res
    if not connected:
        return None               # port closed/filtered — don't try the other proto
    res2, _ = probe[order[1]](host, port, timeout)
    return res2


def alpn_supports_h2(host: str, port: int, timeout: float, insecure: bool = False) -> bool:
    """Return True if the TLS endpoint negotiates HTTP/2 via ALPN."""
    ctx = _tls_context(insecure)
    try:
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    except NotImplementedError:
        return False
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                return tls.selected_alpn_protocol() == "h2"
    except OSError:
        return False
