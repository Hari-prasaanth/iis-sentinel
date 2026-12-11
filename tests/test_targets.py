"""Tests for target parsing (no network)."""
import pytest

from iis_sentinel.targets import TargetError, expand_token, parse_targets


def test_single_host():
    assert expand_token("10.0.0.5") == ["10.0.0.5"]


def test_hostname_passthrough():
    assert expand_token("iis.corp.local") == ["iis.corp.local"]


def test_cidr_24():
    hosts = expand_token("10.0.0.0/30")
    # /30 usable hosts
    assert hosts == ["10.0.0.1", "10.0.0.2"]


def test_cidr_32_is_single_host():
    assert expand_token("10.0.0.7/32") == ["10.0.0.7"]


def test_short_range():
    assert expand_token("10.0.0.10-12") == ["10.0.0.10", "10.0.0.11", "10.0.0.12"]


def test_explicit_range():
    assert expand_token("10.0.0.254-10.0.1.1") == [
        "10.0.0.254", "10.0.0.255", "10.0.1.0", "10.0.1.1"
    ]


def test_bad_range_raises():
    with pytest.raises(TargetError):
        expand_token("10.0.0.20-10")


def test_comment_and_blank_skipped():
    assert expand_token("  ") == []
    assert expand_token("# a comment") == []


def test_parse_targets_dedup_and_order():
    out = parse_targets(["10.0.0.1,10.0.0.1", "10.0.0.2"])
    assert out == ["10.0.0.1", "10.0.0.2"]


def test_parse_targets_max_hosts():
    with pytest.raises(TargetError):
        parse_targets(["10.0.0.0/16"], max_hosts=100)
