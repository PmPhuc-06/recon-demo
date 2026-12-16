"""Input validation helpers for hostnames, DNS record types, and port lists."""

from __future__ import annotations

import ipaddress
import re

_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")

ALLOWED_DNS_RECORDS: frozenset[str] = frozenset(
    {"A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "SRV", "PTR", "CAA"}
)


def is_valid_hostname(hostname: str) -> bool:
    """Validate an RFC 1123 hostname, rejecting leading '-', '/', and invalid labels."""
    if not isinstance(hostname, str) or not hostname:
        return False
    if hostname.startswith(("-", "/")) or "/" in hostname:
        return False
    if any(ch.isspace() for ch in hostname):
        return False
    if len(hostname) > 253:
        return False

    labels = hostname.split(".")
    for label in labels:
        if not (1 <= len(label) <= 63):
            return False
        if not _LABEL_RE.fullmatch(label):
            return False
    return True


def is_valid_ip(value: str) -> bool:
    """Return True if value is a valid IPv4 or IPv6 address."""
    if not isinstance(value, str) or not value:
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def validate_dns_record(record_type: str) -> str:
    """Validate a DNS record type against an allowlist and return its uppercase form."""
    if not isinstance(record_type, str) or not record_type.strip():
        raise ValueError("DNS record type must be a non-empty string.")
    normalized = record_type.strip().upper()
    if normalized not in ALLOWED_DNS_RECORDS:
        raise ValueError(
            f"Unsupported DNS record type {record_type!r}; "
            f"allowed: {sorted(ALLOWED_DNS_RECORDS)}."
        )
    return normalized


def parse_ports(text: str, max_ports: int = 20) -> list[int]:
    """Parse comma-separated ports and ranges (1-65535) with deduplication and max limit."""
    if max_ports <= 0:
        raise ValueError("max_ports must be a positive integer.")
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Port specification must not be empty.")

    ports: set[int] = set()
    for raw_part in text.split(","):
        part = raw_part.strip()
        if not part:
            raise ValueError(f"Empty port entry in {text!r}.")

        if "-" in part:
            start_str, sep, end_str = part.partition("-")
            if not sep or "-" in end_str or not start_str.isdigit() or not end_str.isdigit():
                raise ValueError(f"Invalid port range {part!r}.")
            start = int(start_str)
            end = int(end_str)
            if not (1 <= start <= 65535 and 1 <= end <= 65535) or start > end:
                raise ValueError(f"Port range {part!r} is out of valid bounds (1-65535).")
            if (end - start + 1) > max_ports:
                raise ValueError(
                    f"Port range {part!r} exceeds maximum allowed ports ({max_ports})."
                )
            ports.update(range(start, end + 1))
        else:
            if not part.isdigit():
                raise ValueError(f"Invalid port {part!r}.")
            port = int(part)
            if not (1 <= port <= 65535):
                raise ValueError(f"Port {port} is out of valid bounds (1-65535).")
            ports.add(port)

        if len(ports) > max_ports:
            raise ValueError(f"Total unique ports exceed maximum allowed ({max_ports}).")

    return sorted(ports)
