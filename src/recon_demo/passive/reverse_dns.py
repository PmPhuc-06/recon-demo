"""Passive reverse DNS lookup using socket.gethostbyaddr."""

from __future__ import annotations

import ipaddress
import socket
from typing import Any


def reverse(ip: str) -> dict[str, Any]:
    """Validate an IP address and perform a reverse DNS PTR lookup."""
    if not isinstance(ip, str) or not ip.strip():
        raise ValueError("IP address must be a non-empty string.")
    ip_obj = ipaddress.ip_address(ip.strip())
    ip_str = str(ip_obj)

    try:
        hostname, aliases, addresses = socket.gethostbyaddr(ip_str)
    except (socket.herror, socket.gaierror, OSError) as exc:
        return {
            "module": "reverse_dns",
            "target": ip_str,
            "passive": True,
            "available": True,
            "source": "socket.gethostbyaddr",
            "hostname": None,
            "aliases": [],
            "addresses": [],
            "error": str(exc),
        }

    return {
        "module": "reverse_dns",
        "target": ip_str,
        "passive": True,
        "available": True,
        "source": "socket.gethostbyaddr",
        "hostname": hostname,
        "aliases": list(aliases),
        "addresses": list(addresses),
        "error": None,
    }
