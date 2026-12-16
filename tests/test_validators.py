"""Tests for hostname, DNS record whitelist, and port specification validators."""

from __future__ import annotations

import pytest

from recon_demo.core.validators import is_valid_hostname, parse_ports, validate_dns_record


@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        ("example.com", True),
        ("sub-1.example.com", True),
        ("a" * 63 + ".com", True),
        ("a" * 64 + ".com", False),
        ("a." * 126 + "com", False),
        ("-v.example.com", False),
        ("/etc/passwd", False),
        ("bad/path.example.com", False),
        ("example..com", False),
        ("", False),
    ],
)
def test_is_valid_hostname(hostname: str, expected: bool) -> None:
    assert is_valid_hostname(hostname) is expected


@pytest.mark.parametrize("record", ["a", "AAAA", "mx", "NS", "txt", "CNAME", "SOA", "SRV", "PTR", "CAA"])
def test_validate_dns_record_allowed(record: str) -> None:
    assert validate_dns_record(record) == record.upper()


@pytest.mark.parametrize("bad_record", ["-h", "--help", "A; ls", "ANY", ""])
def test_validate_dns_record_rejected(bad_record: str) -> None:
    with pytest.raises(ValueError):
        validate_dns_record(bad_record)


def test_parse_ports_valid_and_deduped() -> None:
    assert parse_ports("1,80,443,80,20-22,65535", max_ports=20) == [1, 20, 21, 22, 80, 443, 65535]


@pytest.mark.parametrize("bad_ports", ["0", "65536", "80,99999", "1-30", "25-20", "abc", "-80", ""])
def test_parse_ports_invalid(bad_ports: str) -> None:
    with pytest.raises(ValueError):
        parse_ports(bad_ports, max_ports=20)
