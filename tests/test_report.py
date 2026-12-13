"""Tests for table filtering and the vulnerable-only summary (no network)."""
import io

from iis_sentinel import report
from iis_sentinel.detectors.base import ERROR, Finding, VULNERABLE


def _vuln():
    return Finding("CVE-2026-142748", "NemesIIS", "10.0.0.21", 443, "https",
                   severity="CRITICAL", status=VULNERABLE, proof="RCE confirmed",
                   detail={"machine_name": "WEBSRV01", "aspnet_build": "4.0.15713.0"})


def _err():
    return Finding("CVE-2026-142748", "NemesIIS", "10.0.0.9", 443, "https",
                   severity="CRITICAL", status=ERROR, error="cert fail")


def test_table_hides_errors_by_default():
    s = io.StringIO()
    report.print_table([_vuln(), _err()], s, color=False)
    out = s.getvalue()
    assert "10.0.0.21" in out        # vulnerable row shown
    assert "10.0.0.9" not in out     # error row hidden


def test_table_show_all_includes_errors():
    s = io.StringIO()
    report.print_table([_vuln(), _err()], s, color=False, show_all=True)
    assert "10.0.0.9" in s.getvalue()


def test_vuln_summary_lists_only_vuln():
    s = io.StringIO()
    report.print_vuln_summary([_vuln(), _err()], s, color=False)
    out = s.getvalue()
    assert "VULNERABLE HOSTS" in out
    assert "10.0.0.21" in out and "WEBSRV01" in out and "4.0.15713.0" in out
    assert "10.0.0.9" not in out


def test_vuln_summary_empty_when_none():
    s = io.StringIO()
    report.print_vuln_summary([_err()], s, color=False)
    assert s.getvalue() == ""
