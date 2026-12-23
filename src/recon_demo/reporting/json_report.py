"""JSON report serializer and loader for ReconReport."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from recon_demo.models import Finding, ReconReport

SCHEMA_VERSION = 1


def _finding_label(finding: Finding | dict[str, Any]) -> str:
    if isinstance(finding, Finding):
        passive = finding.passive
        source = finding.source
    else:
        passive = bool(finding.get("passive", True))
        source = str(finding.get("source", ""))

    if not passive:
        return "ACTIVE"
    if "offline" in source.lower():
        return "OFFLINE-SAMPLE"
    return "PASSIVE"


def to_payload(data: ReconReport | dict[str, Any]) -> dict[str, Any]:
    """Convert a ReconReport or dictionary into a schema-versioned JSON dictionary."""
    if isinstance(data, ReconReport):
        payload = data.to_dict()
        findings_raw = payload.get("findings") or []
    else:
        payload = dict(data)
        findings_raw = payload.get("findings") or []

    payload["schema_version"] = SCHEMA_VERSION
    if "finished_at" in payload and "generated_at" not in payload:
        payload["generated_at"] = payload["finished_at"]

    single_module_active = (
        not isinstance(data, ReconReport)
        and "findings" not in payload
        and payload.get("passive") is False
    )
    has_active = single_module_active or any(
        not (f.passive if isinstance(f, Finding) else bool(f.get("passive", True)))
        for f in findings_raw
    )
    payload["has_active"] = has_active
    if has_active:
        payload["authorization_banner"] = "AUTHORIZED LAB ONLY"

    if isinstance(data, ReconReport) or "findings" in payload:
        payload["modules"] = [
            {
                "module": f.module if isinstance(f, Finding) else str(f.get("module", "")),
                "label": _finding_label(f),
            }
            for f in findings_raw
        ]

    return payload


def render(data: ReconReport | dict[str, Any]) -> str:
    """Serialize report data to sorted, formatted UTF-8 JSON."""
    payload = to_payload(data)
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False, default=str)


def write(data: ReconReport | dict[str, Any], out_path: str | Path) -> Path:
    """Write formatted JSON report output to disk and return the resolved path."""
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render(data) + "\n", encoding="utf-8")
    return path


def _require_field(raw: dict[str, Any], field: str, context: str) -> Any:
    if field not in raw:
        raise ValueError(f"Invalid {context}: missing required field {field!r}.")
    return raw[field]


def _report_from_dict(raw: dict[str, Any], file_path: Path) -> ReconReport:
    findings_raw = raw.get("findings") or []
    if not isinstance(findings_raw, list):
        raise ValueError(f"Invalid report schema in {file_path}: 'findings' must be a list.")

    findings: list[Finding] = []
    for index, item in enumerate(findings_raw):
        if not isinstance(item, dict):
            raise ValueError(f"Invalid finding entry #{index} in JSON report.")
        for field in ("module", "category", "target", "source", "passive", "timestamp"):
            _require_field(item, field, f"finding entry #{index}")
        data = item.get("data")
        if data is None:
            data = {}
        if not isinstance(data, dict):
            raise ValueError(f"Invalid finding entry #{index}: 'data' must be an object.")
        findings.append(
            Finding(
                module=str(item["module"]),
                category=item["category"],
                target=str(item["target"]),
                source=str(item["source"]),
                passive=bool(item["passive"]),
                data=dict(data),
                timestamp=str(item["timestamp"]),
                evidence_path=item.get("evidence_path"),
                ceh_ref=item.get("ceh_ref"),
                error=item.get("error"),
            )
        )

    for field in ("target", "scope", "started_at"):
        _require_field(raw, field, f"report schema in {file_path}")

    summary = raw.get("summary")
    if summary is None:
        summary = {}
    if not isinstance(summary, dict):
        raise ValueError(f"Invalid report schema in {file_path}: 'summary' must be an object.")

    finished_at = raw.get("finished_at") or raw.get("generated_at")
    return ReconReport(
        target=str(raw["target"]),
        scope=str(raw["scope"]),
        findings=findings,
        started_at=str(raw["started_at"]),
        finished_at=str(finished_at) if finished_at is not None else None,
        summary=dict(summary),
        risk_notes=[str(note) for note in (raw.get("risk_notes") or [])],
        ai_analysis=raw.get("ai_analysis"),
    )


def load_report_data(path: str | Path) -> ReconReport | dict[str, Any]:
    """Load either a full ReconReport JSON or a single-module output JSON dictionary."""
    file_path = Path(path)
    raw = json.loads(file_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Expected JSON object in report file: {file_path}")

    if "findings" in raw:
        return _report_from_dict(raw, file_path)

    module_name = raw.get("module")
    if not isinstance(module_name, str) or not module_name.strip():
        raise ValueError(
            f"Invalid report JSON in {file_path}: expected a full report with 'findings' "
            "or a module output with a non-empty 'module' field."
        )
    return raw


def load_report(path: str | Path) -> ReconReport:
    """Load a full JSON report file back into a ReconReport instance."""
    file_path = Path(path)
    raw = json.loads(file_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Expected JSON object in report file: {file_path}")
    if "findings" not in raw:
        raise ValueError(f"Invalid report schema in {file_path}: missing required field 'findings'.")
    return _report_from_dict(raw, file_path)
