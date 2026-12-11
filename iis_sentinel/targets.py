"""Target parsing: turn user-supplied subnet specifications into a concrete,
de-duplicated list of hosts.

Accepted token forms (comma-separated, or one per line in a targets file):

    10.0.0.5                 single IPv4 / IPv6 address
    host.corp.local          hostname (passed through unchanged)
    10.0.0.0/24              CIDR network (usable hosts only)
    10.0.0.10-20             short range (last octet)
    10.0.0.10-10.0.0.50      explicit range
    2001:db8::/120           IPv6 CIDR

Whitespace around tokens is ignored. Blank tokens and `#` comment lines
(in targets files) are skipped.
"""
from __future__ import annotations

import ipaddress
from typing import Iterable, List

# A guard so a fat-fingered CIDR (e.g. /8) does not silently expand to millions
# of hosts. Override with parse_targets(..., max_hosts=...).
DEFAULT_MAX_HOSTS = 65536


class TargetError(ValueError):
    """Raised when a target token cannot be parsed."""


def _looks_like_ipv4_start(token: str) -> bool:
    left = token.split("-", 1)[0].strip()
    try:
        ipaddress.IPv4Address(left)
        return True
    except ipaddress.AddressValueError:
        return False


def _expand_range(token: str) -> List[str]:
    left, right = token.split("-", 1)
    left, right = left.strip(), right.strip()
    try:
        start = ipaddress.IPv4Address(left)
        if "." in right:
            end = ipaddress.IPv4Address(right)
        else:
            base = left.rsplit(".", 1)[0]
            end = ipaddress.IPv4Address(f"{base}.{int(right)}")
    except (ipaddress.AddressValueError, ValueError) as exc:
        raise TargetError(f"invalid range: {token!r}") from exc
    if int(end) < int(start):
        raise TargetError(f"range end is before start: {token!r}")
    return [str(ipaddress.IPv4Address(i)) for i in range(int(start), int(end) + 1)]


def _expand_cidr(token: str) -> List[str]:
    try:
        net = ipaddress.ip_network(token, strict=False)
    except ValueError as exc:
        raise TargetError(f"invalid CIDR: {token!r}") from exc
    hosts = [str(h) for h in net.hosts()]
    # /32 and /128 have no .hosts(); treat the network address itself as the host.
    if not hosts:
        hosts = [str(net.network_address)]
    return hosts


def expand_token(token: str) -> List[str]:
    """Expand a single target token into zero or more host strings."""
    token = token.strip()
    if not token or token.startswith("#"):
        return []
    if "/" in token:
        return _expand_cidr(token)
    if "-" in token and _looks_like_ipv4_start(token):
        return _expand_range(token)
    # A bare IP validates cleanly; anything else is treated as a hostname.
    return [token]


def parse_targets(
    specs: Iterable[str],
    max_hosts: int = DEFAULT_MAX_HOSTS,
) -> List[str]:
    """Parse an iterable of specs (each possibly comma-separated) into a
    de-duplicated, order-preserving list of host strings."""
    seen = set()
    hosts: List[str] = []
    for spec in specs:
        if spec is None:
            continue
        for token in str(spec).split(","):
            for host in expand_token(token):
                if host not in seen:
                    seen.add(host)
                    hosts.append(host)
                    if len(hosts) > max_hosts:
                        raise TargetError(
                            f"expanded target set exceeds max_hosts={max_hosts}; "
                            "narrow the range or raise --max-hosts"
                        )
    return hosts


def read_targets_file(path: str) -> List[str]:
    """Read tokens from a file, one per line (comments and blanks skipped)."""
    out: List[str] = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                out.append(line)
    return out
