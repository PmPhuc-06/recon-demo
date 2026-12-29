"""Passive reverse DNS lookup using socket.gethostbyaddr or offline sample fixtures."""

from __future__ import annotations

import ipaddress
import json
import socket
from pathlib import Path
from typing import Any


def _sample_rdns_path() -> Path:
    repo_candidate = Path(__file__).resolve().parents[3] / "samples" / "sample_rdns.json"
    if repo_candidate.is_file():
        return repo_candidate
    return Path.cwd() / "samples" / "sample_rdns.json"


def reverse(ip: str, offline: bool = False) -> dict[str, Any]:
    """Validate an IP address and perform a reverse DNS PTR lookup."""
    if not isinstance(ip, str) or not ip.strip():
        raise ValueError("IP address must be a non-empty string.")
    ip_obj = ipaddress.ip_address(ip.strip())
    ip_str = str(ip_obj)

    if offline:
        sample_path = _sample_rdns_path()
        raw = json.loads(sample_path.read_text(encoding="utf-8"))
        entry = raw.get(ip_str) if isinstance(raw, dict) else None
        if isinstance(entry, dict):
            return {
                "module": "reverse_dns",
                "target": ip_str,
                "passive": True,
                "available": True,
                "source": "offline sample",
                "ptr_found": True,
                "hostname": entry.get("hostname"),
                "aliases": list(entry.get("aliases") or []),
                "addresses": list(entry.get("addresses") or []),
                "error": None,
            }
        return {
            "module": "reverse_dns",
            "target": ip_str,
            "passive": True,
            "available": True,
            "source": "offline sample",
            "ptr_found": False,
            "hostname": None,
            "aliases": [],
            "addresses": [],
            "error": None,
        }

    try:
        hostname, aliases, addresses = socket.gethostbyaddr(ip_str)
    except socket.herror as exc:
        return {
            "module": "reverse_dns",
            "target": ip_str,
            "passive": True,
            "available": True,
            "source": "socket.gethostbyaddr",
            "ptr_found": False,
            "hostname": None,
            "aliases": [],
            "addresses": [],
            "note": f"No PTR record found ({exc})",
            "error": None,
        }
    except (socket.gaierror, OSError) as exc:
        return {
            "module": "reverse_dns",
            "target": ip_str,
            "passive": True,
            "available": True,
            "source": "socket.gethostbyaddr",
            "ptr_found": False,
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
        "ptr_found": True,
        "hostname": hostname,
        "aliases": list(aliases),
        "addresses": list(addresses),
        "error": None,
    }
