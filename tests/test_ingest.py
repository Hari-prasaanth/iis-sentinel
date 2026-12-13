"""Tests for port parsing and nmap XML ingest (no network)."""
from iis_sentinel import ingest, netutil


def test_parse_ports_list_and_range():
    assert netutil.parse_ports("80,443") == [80, 443]
    assert netutil.parse_ports("8000-8002") == [8000, 8001, 8002]
    assert netutil.parse_ports("443,443,80") == [80, 443]   # dedup + sort


def test_parse_ports_presets():
    assert netutil.parse_ports("web") == list(netutil.DEFAULT_WEB_PORTS)
    assert netutil.parse_ports(None) is None
    assert len(netutil.parse_ports("all")) == 65535


def test_parse_nmap_xml(tmp_path):
    xml = tmp_path / "scan.xml"
    xml.write_text(
        '<?xml version="1.0"?>\n'
        '<nmaprun><host><address addr="10.0.0.5" addrtype="ipv4"/>\n'
        '<ports>\n'
        '<port protocol="tcp" portid="8443"><state state="open"/></port>\n'
        '<port protocol="tcp" portid="21"><state state="closed"/></port>\n'
        '</ports></host></nmaprun>\n'
    )
    pairs = ingest.parse_nmap_xml(str(xml))
    assert ("10.0.0.5", 8443) in pairs
    assert ("10.0.0.5", 21) not in pairs          # closed ports skipped
    hosts, eps = ingest.hosts_and_endpoints(pairs)
    assert hosts == ["10.0.0.5"]
    assert ("10.0.0.5", 8443) in eps
