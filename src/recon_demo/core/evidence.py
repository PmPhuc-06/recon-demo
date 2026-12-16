"""Evidence persistence with SHA-256 integrity header."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from pathlib import Path

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_HEADER_PREFIX = "# SHA-256: "


def _sanitize_component(value: str) -> str:
    cleaned = _SAFE_NAME_RE.sub("_", value.strip()).strip("._")
    return cleaned or "unknown"


def save_evidence(
    module: str,
    target: str,
    content: str,
    evidence_dir: str | Path = "reports/evidence",
    timestamp: str | None = None,
) -> str:
    """Save evidence to reports/evidence/<module>_<target>_<ts>.txt with SHA-256 on line 1."""
    ts = timestamp or datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe_module = _sanitize_component(module)
    safe_target = _sanitize_component(target)
    safe_ts = _sanitize_component(ts)

    target_dir = Path(evidence_dir)
    target_dir.mkdir(parents=True, exist_ok=True)

    file_path = target_dir / f"{safe_module}_{safe_target}_{safe_ts}.txt"
    body_bytes = content.encode("utf-8")
    digest = hashlib.sha256(body_bytes).hexdigest()

    header = f"{_HEADER_PREFIX}{digest}\n"
    file_path.write_text(header + content, encoding="utf-8")
    return str(file_path)


def verify_evidence(path: str | Path) -> bool:
    """Verify that an evidence file's body matches the SHA-256 digest on its first line."""
    file_path = Path(path)
    raw = file_path.read_text(encoding="utf-8")
    first_line, sep, body = raw.partition("\n")
    if not sep or not first_line.startswith(_HEADER_PREFIX):
        return False
    expected_digest = first_line[len(_HEADER_PREFIX) :].strip()
    actual_digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
    return expected_digest == actual_digest
