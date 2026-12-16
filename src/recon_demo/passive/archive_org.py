"""Archive.org Wayback Machine URL builder (no network requests sent)."""

from __future__ import annotations

import urllib.parse
from pathlib import Path
from typing import Any

from recon_demo.core.scope_guard import ScopeGuard


def build_urls(domain: str, config_path: str | Path | None = None) -> dict[str, Any]:
    """Build Wayback Machine and CDX API URLs for a passive-scoped domain."""
    target = ScopeGuard(config_path).require_passive(domain)
    encoded = urllib.parse.quote(target, safe=".")
    wayback_url = f"https://web.archive.org/web/*/{encoded}"
    cdx_api_url = (
        f"https://web.archive.org/cdx/search/cdx?url={encoded}/*&output=json"
        "&collapse=urlkey&limit=50"
    )
    return {
        "module": "archive_org",
        "target": target,
        "passive": True,
        "available": True,
        "source": "url_builder",
        "wayback_url": wayback_url,
        "cdx_api_url": cdx_api_url,
        "urls": [wayback_url, cdx_api_url],
        "error": None,
    }
