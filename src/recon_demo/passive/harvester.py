"""theHarvester passive OSINT wrapper with source whitelist and offline sample support."""

from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path
from typing import Any

from recon_demo.core.safe_exec import run_tool
from recon_demo.core.scope_guard import ScopeGuard

ALLOWED_SOURCES: frozenset[str] = frozenset(
    {"crtsh", "duckduckgo", "rapiddns", "hackertarget", "otx"}
)
MAX_LIMIT = 200
HARVESTER_BINARIES: tuple[str, ...] = ("theHarvester", "theharvester")


def _sample_harvester_path() -> Path:
    repo_candidate = Path(__file__).resolve().parents[3] / "samples" / "sample_harvester.json"
    if repo_candidate.is_file():
        return repo_candidate
    return Path.cwd() / "samples" / "sample_harvester.json"


def _normalize_payload(raw: Any) -> dict[str, list[str]]:
    data = raw if isinstance(raw, dict) else {}
    normalized: dict[str, list[str]] = {}
    for key in ("emails", "hosts", "ips", "urls"):
        items = data.get(key) or []
        seen: list[str] = []
        if isinstance(items, list):
            for entry in items:
                val = str(entry).strip()
                if val and val not in seen:
                    seen.append(val)
        normalized[key] = seen
    return normalized


def _find_harvester_binary() -> str | None:
    for candidate in HARVESTER_BINARIES:
        if shutil.which(candidate) is not None:
            return candidate
    return None


def _read_harvester_json(output_dir: Path, base_name: str) -> dict[str, Any] | None:
    candidates = [
        output_dir / f"{base_name}.json",
        output_dir / base_name,
    ]
    candidates.extend(sorted(output_dir.glob("*.json")))
    for path in candidates:
        if path.is_file():
            try:
                parsed = json.loads(path.read_text(encoding="utf-8", errors="replace"))
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                continue
    return None


def validate_source(source: str) -> str:
    """Validate and normalize a theHarvester public source name."""
    if not isinstance(source, str) or not source.strip():
        raise ValueError("theHarvester source must be a non-empty string.")
    src = source.strip().lower()
    if src not in ALLOWED_SOURCES:
        raise ValueError(
            f"Unsupported theHarvester source {source!r}; "
            f"allowed public sources: {sorted(ALLOWED_SOURCES)}."
        )
    return src


def validate_limit(limit: int) -> int:
    """Validate a theHarvester result limit."""
    if not isinstance(limit, int) or isinstance(limit, bool) or not (1 <= limit <= MAX_LIMIT):
        raise ValueError(f"limit must be an integer between 1 and {MAX_LIMIT}.")
    return limit


def harvest(
    domain: str,
    source: str = "crtsh",
    limit: int = 50,
    offline: bool = False,
    config_path: str | Path | None = None,
) -> dict[str, Any]:
    """Run theHarvester against a passive-scoped domain using whitelisted public sources."""
    target = ScopeGuard(config_path).require_passive(domain)
    src = validate_source(source)
    limit = validate_limit(limit)

    if offline:
        raw_samples = json.loads(_sample_harvester_path().read_text(encoding="utf-8"))
        domain_entry = raw_samples.get(target) if isinstance(raw_samples, dict) else None
        if domain_entry is None:
            return {
                "module": "harvester",
                "target": target,
                "passive": True,
                "available": False,
                "source": "offline sample",
                "source_engine": src,
                "data": _normalize_payload({}),
                "error": f"No offline sample harvester fixture found for {target!r}.",
            }
        return {
            "module": "harvester",
            "target": target,
            "passive": True,
            "available": True,
            "source": "offline sample",
            "source_engine": src,
            "data": _normalize_payload(domain_entry),
            "error": None,
        }

    binary = _find_harvester_binary()
    if binary is None:
        return {
            "module": "harvester",
            "target": target,
            "passive": True,
            "available": False,
            "source": src,
            "data": _normalize_payload({}),
            "hint": "Install theHarvester or retry with --offline to use samples/sample_harvester.json.",
            "error": "theHarvester binary not installed",
        }

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        out_base = tmp_path / "harvester_out"
        res = run_tool(
            binary,
            ["-d", target, "-b", src, "-l", str(limit), "-f", str(out_base)],
            timeout=60,
            supports_double_dash=False,
        )
        parsed = _read_harvester_json(tmp_path, "harvester_out")
        if parsed is not None:
            return {
                "module": "harvester",
                "target": target,
                "passive": True,
                "available": True,
                "source": f"{binary}:{src}",
                "data": _normalize_payload(parsed),
                "error": None,
            }

        return {
            "module": "harvester",
            "target": target,
            "passive": True,
            "available": bool(res.get("available")),
            "source": f"{binary}:{src}",
            "data": _normalize_payload({}),
            "hint": "Check network access or retry with --offline.",
            "error": res.get("error") or res.get("stderr") or "theHarvester produced no JSON output",
        }
