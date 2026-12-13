"""Ingest open ports from an nmap XML report (`nmap -oX ...`).

Recommended workflow for full-port coverage without IIS-Sentinel having to crawl
65k ports itself:

    nmap -p- --open -oX scan.xml 10.0.0.0/24
    python -m iis_sentinel --nmap scan.xml --cve nemesiis

IIS-Sentinel then runs its own HTTP/HTTPS service detection on each open port, so
it correctly handles IIS on any port (8080, 8443, ...), not just 80/443.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import List, Set, Tuple


def parse_nmap_xml(path: str) -> Set[Tuple[str, int]]:
    """Return a set of (host, port) for every open TCP port in an nmap XML file."""
    pairs: Set[Tuple[str, int]] = set()
    root = ET.parse(path).getroot()
    for host in root.iter("host"):
        addr = None
        for a in host.iter("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                addr = a.get("addr")
                break
        if not addr:
            continue
        for p in host.iter("port"):
            if p.get("protocol") != "tcp":
                continue
            state = p.find("state")
            if state is not None and state.get("state") == "open":
                try:
                    pairs.add((addr, int(p.get("portid"))))
                except (TypeError, ValueError):
                    continue
    return pairs


def hosts_and_endpoints(pairs: Set[Tuple[str, int]]) -> Tuple[List[str], Set[Tuple[str, int]]]:
    """Split (host, port) pairs into a unique host list and the endpoint set."""
    hosts: List[str] = []
    seen = set()
    for h, _ in sorted(pairs):
        if h not in seen:
            seen.add(h)
            hosts.append(h)
    return hosts, set(pairs)
