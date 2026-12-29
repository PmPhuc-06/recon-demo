"""Markdown report formatter with dynamic backtick fence sizing."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from recon_demo.models import Finding, ReconReport

_BACKTICK_RUN_RE = re.compile(r"`+")


def fence_for(text: str) -> str:
    """Return a backtick fence longer than any backtick sequence in text."""
    runs = _BACKTICK_RUN_RE.findall(text)
    longest = max((len(run) for run in runs), default=0)
    return "`" * max(3, longest + 1)


def _finding_label(finding: Finding) -> str:
    if not finding.passive:
        return "ACTIVE"
    if "offline" in finding.source.lower():
        return "OFFLINE-SAMPLE"
    return "PASSIVE"


def _fenced_block(content: str, lang: str = "json") -> str:
    fence = fence_for(content)
    return f"{fence}{lang}\n{content}\n{fence}"


def _format_cell(value: Any) -> str:
    return str(value).replace("\n", " ").replace("|", "\\|")


def _coerce_report(data: ReconReport | dict[str, Any]) -> ReconReport:
    if isinstance(data, ReconReport):
        return data
    mod = str(data.get("module", "module_output"))
    target = str(data.get("target", "unknown"))
    passive = bool(data.get("passive", True))
    finding = Finding(
        module=mod,
        category=data.get(
            "category",
            "network"
            if mod in ("port_scan", "traceroute", "dns_lookup", "dns_active", "reverse_dns", "ip_geolocation")
            else "organization",
        ),
        target=target,
        source=str(data.get("source", mod)),
        passive=passive,
        data=dict(data),
        timestamp=str(data.get("timestamp", "")),
        ceh_ref=data.get("ceh_ref"),
        error=data.get("error"),
    )
    return ReconReport(
        target=target,
        scope="passive" if passive else "active",
        findings=[finding],
        started_at="",
        finished_at="",
        summary={"total_findings": 1},
        risk_notes=[],
        ai_analysis=None,
    )


def render(data: ReconReport | dict[str, Any]) -> str:
    """Render a ReconReport or module output dictionary as Markdown."""
    report = _coerce_report(data)
    lines: list[str] = []

    has_active = any(not f.passive for f in report.findings)
    if has_active:
        lines.append("> **AUTHORIZED LAB ONLY**")
        lines.append("")

    generated_at = report.finished_at or ""
    lines.append(f"# Báo cáo Reconnaissance: `{report.target}`")
    lines.append("")
    lines.append("## Thông tin chung")
    lines.append("")
    lines.append(f"- **Target:** `{report.target}`")
    lines.append(f"- **Scope snapshot:** `{report.scope}`")
    lines.append(f"- **Started at:** `{report.started_at}`")
    lines.append(f"- **Finished at:** `{report.finished_at or ''}`")
    lines.append(f"- **Generated at:** `{generated_at}`")
    lines.append("")

    lines.append("### Danh sách module")
    lines.append("")
    lines.append("| # | Module | Target | Nhãn | CEH Ref | Trạng thái |")
    lines.append("|---|---|---|---|---|---|")
    for idx, finding in enumerate(report.findings, start=1):
        label = _finding_label(finding)
        status = "ERROR" if finding.error else "OK"
        lines.append(
            f"| {idx} | {_format_cell(finding.module)} | {_format_cell(finding.target)} "
            f"| {label} | {_format_cell(finding.ceh_ref or '-')} | {status} |"
        )
    lines.append("")

    lines.append("## Tổng hợp")
    lines.append("")
    if report.summary:
        lines.append("| Chỉ số | Giá trị |")
        lines.append("|---|---|")
        for key, value in report.summary.items():
            rendered_val = json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list)) else str(value)
            lines.append(f"| {_format_cell(key)} | {_format_cell(rendered_val)} |")
    else:
        lines.append("Không có dữ liệu tổng hợp.")
    lines.append("")

    lines.append("## Phân tích AI & Countermeasures")
    lines.append("")
    if report.ai_analysis:
        ai = report.ai_analysis
        lines.append(f"- **Mode:** `{ai.get('mode', 'rule-based')}`")
        if ai.get("note"):
            lines.append(f"- **Note:** {ai['note']}")
        if ai.get("executive_summary"):
            lines.append("")
            lines.append(str(ai["executive_summary"]))
        risk_items = ai.get("risk_items") or []
        if risk_items:
            lines.append("")
            lines.append("### Risk Items")
            lines.append("")
            lines.append("| Severity | CEH Ref | Title | Evidence |")
            lines.append("|---|---|---|---|")
            for item in risk_items:
                lines.append(
                    f"| {_format_cell(item.get('severity', 'info'))} "
                    f"| {_format_cell(item.get('ceh_ref', '-'))} "
                    f"| {_format_cell(item.get('title', ''))} "
                    f"| {_format_cell(item.get('evidence', ''))} |"
                )
        countermeasures = ai.get("countermeasures") or []
        if countermeasures:
            lines.append("")
            lines.append("### Countermeasures")
            lines.append("")
            for cm in countermeasures:
                if isinstance(cm, dict):
                    lines.append(f"- **[{cm.get('ceh_ref', 'M02')}]** {cm.get('action', '')}")
                else:
                    lines.append(f"- {cm}")
        if ai.get("ai_prompt_template"):
            lines.append("")
            lines.append("### AI Prompt Template")
            lines.append("")
            lines.append(_fenced_block(str(ai["ai_prompt_template"]), lang="text"))
    else:
        lines.append("Không có dữ liệu phân tích AI.")
    lines.append("")

    lines.append("## Ghi chú rủi ro")
    lines.append("")
    if report.risk_notes:
        for note in report.risk_notes:
            lines.append(f"- {note}")
    else:
        lines.append("- Không có ghi chú rủi ro.")
    lines.append("")

    lines.append("## Chi tiết phát hiện")
    lines.append("")
    for idx, finding in enumerate(report.findings, start=1):
        label = _finding_label(finding)
        lines.append(f"### {idx}. `{finding.module}` ({label})")
        lines.append("")
        lines.append(f"- **Category:** `{finding.category}`")
        lines.append(f"- **Target:** `{finding.target}`")
        lines.append(f"- **Source:** `{finding.source}`")
        lines.append(f"- **CEH Ref:** `{finding.ceh_ref or '-'}`")
        lines.append(f"- **Timestamp:** `{finding.timestamp}`")
        lines.append(f"- **Evidence Path:** `{finding.evidence_path or '-'}`")
        if finding.error:
            lines.append(f"- **ERROR:** `{finding.error}`")
        lines.append("")
        payload_json = json.dumps(finding.data, indent=2, ensure_ascii=False, default=str)
        lines.append(_fenced_block(payload_json, lang="json"))
        lines.append("")

    return "\n".join(lines)


def write(data: ReconReport | dict[str, Any], out_path: str | Path) -> Path:
    """Write Markdown report to disk and return the resolved path."""
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render(data), encoding="utf-8")
    return path
