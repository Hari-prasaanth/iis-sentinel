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
