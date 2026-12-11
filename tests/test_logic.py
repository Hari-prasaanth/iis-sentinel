"""Tests for pure-logic detector helpers (no network)."""
from iis_sentinel.detectors.iis2bleed import (
    _is_inverted, _parse_byteranges, _scan_markers,
)
from iis_sentinel.detectors.nemesiis import path_universal, _MARKER_RE


# --- IIS2BLEED signature logic ---

def test_inverted_signature_canonical():
    # bytes 256-(254): end == start - 2
    assert _is_inverted(256, 254) is True


def test_inverted_signature_general_below():
    assert _is_inverted(1000, 10) is True


def test_normal_range_not_inverted():
    assert _is_inverted(0, 99) is False


def test_parse_byteranges_extracts_inverted_part():
    boundary = "SEP123"
    body = (
        f"--{boundary}\r\n"
        "Content-Type: image/png\r\n"
        "Content-Range: bytes 256-254/27487\r\n\r\n"
        "LEAKED-BYTES-HERE\r\n"
        f"--{boundary}--\r\n"
    ).encode()
    headers = {"content-type": f'multipart/byteranges; boundary={boundary}'}
    parts = _parse_byteranges(headers, body)
    assert len(parts) == 1
    start, end, total, data = parts[0]
    assert (start, end, total) == (256, 254, 27487)
    assert _is_inverted(start, end)
    assert b"LEAKED-BYTES-HERE" in data


def test_scan_markers_presence_only():
    data = b'<machineKey validationKey="ABCDEF0123456789ABCDEF0123456789ABCDEF01"/>'
    markers = _scan_markers(data)
    assert markers["machineKey"] is True
    assert markers["validationKey"] is True
    assert markers["connectionString"] is False


# --- NemesIIS path + marker ---

def test_path_universal_has_traversal_and_winsxs():
    path = path_universal("x86_dummy_dir", "deadbeef")
    assert path.startswith("/(X(A))/")
    assert "/Windows/WinSxS/x86_dummy_dir/default.aspx/" in path
    assert "deadbeef" in path  # nonce embedded


def test_marker_regex_captures_hostname():
    # In a real response the marker is terminated by whitespace or a '<' tag,
    # both excluded by the capture class.
    m = _MARKER_RE.search(b"NEMESIIS-RCE:WEBSRV01\r\n")
    assert m and m.group(1) == b"WEBSRV01"
    m2 = _MARKER_RE.search(b"<p>NEMESIIS-RCE:WEB-SRV_02</p>")
    assert m2 and m2.group(1) == b"WEB-SRV_02"
