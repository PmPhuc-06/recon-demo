"""Passive IP geolocation module defaulting to offline sample fixtures."""

from __future__ import annotations

import ipaddress
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

MAX_GEOIP_BYTES = 65536
GEOIP_TIMEOUT = 5.0


def _sample_geoip_path() -> Path:
    repo_candidate = Path(__file__).resolve().parents[3] / "samples" / "sample_geoip.json"
    if repo_candidate.is_file():
        return repo_candidate
    return Path.cwd() / "samples" / "sample_geoip.json"


def _build_geoip_url(base_url: str, ip_str: str) -> str:
    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid RECON_GEOIP_URL: {base_url!r}")
    if "{ip}" in base_url:
        return base_url.replace("{ip}", urllib.parse.quote(ip_str, safe=":"))
    return f"{base_url.rstrip('/')}/{urllib.parse.quote(ip_str, safe=':')}"


def lookup(ip: str, online: bool = False) -> dict[str, Any]:
    """Look up geolocation metadata for an IP address (offline sample by default)."""
    if not isinstance(ip, str) or not ip.strip():
        raise ValueError("IP address must be a non-empty string.")
    ip_obj = ipaddress.ip_address(ip.strip())
    ip_str = str(ip_obj)

    if not online:
        sample_path = _sample_geoip_path()
        raw = json.loads(sample_path.read_text(encoding="utf-8"))
        entry = raw.get(ip_str) if isinstance(raw, dict) else None
        return {
            "module": "ip_geolocation",
            "target": ip_str,
            "passive": True,
            "available": True,
            "source": "offline sample",
            "data": entry,
            "error": None if entry is not None else f"IP {ip_str} not found in offline sample.",
        }

    base_url = os.environ.get("RECON_GEOIP_URL", "").strip()
    if not base_url:
        raise PermissionError(
            "RECON_GEOIP_URL environment variable is not set; online GeoIP lookup refused."
        )

    url = _build_geoip_url(base_url, ip_str)
    req = urllib.request.Request(url, headers={"User-Agent": "recon-demo/0.1"})
    try:
        with urllib.request.urlopen(req, timeout=GEOIP_TIMEOUT) as resp:
            payload = resp.read(MAX_GEOIP_BYTES).decode("utf-8", errors="replace")
            data = json.loads(payload)
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        return {
            "module": "ip_geolocation",
            "target": ip_str,
            "passive": True,
            "available": False,
            "source": "RECON_GEOIP_URL",
            "data": None,
            "error": f"Online GeoIP lookup failed: {exc}",
        }

    return {
        "module": "ip_geolocation",
        "target": ip_str,
        "passive": True,
        "available": True,
        "source": "RECON_GEOIP_URL",
        "data": data,
        "error": None,
    }
