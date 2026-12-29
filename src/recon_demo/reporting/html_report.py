"""Offline self-contained Security Recon Dashboard HTML report generator."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from recon_demo.models import Finding, ReconReport

_CSS = """
:root {
  --bg: #f8fafc;
  --surface: #ffffff;
  --border: #cbd5e1;
  --text: #0f172a;
  --muted: #475569;
  --accent: #1d4ed8;
  --ok: #15803d;
  --warn: #b45309;
  --danger: #b91c1c;
  --ok-bg: #dcfce7;
  --warn-bg: #fef3c7;
  --danger-bg: #fee2e2;
  --accent-bg: #dbeafe;
  --neutral-bg: #f1f5f9;
}
* {
  box-sizing: border-box;
}
body {
  margin: 0;
  padding: 24px;
  background: var(--bg);
  color: var(--text);
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  font-size: 15px;
  line-height: 1.55;
}
.container {
  max-width: 1180px;
  margin: 0 auto;
}
.lab-banner {
  background: var(--danger);
  color: #ffffff;
  font-weight: 700;
  letter-spacing: 0.08em;
  text-align: center;
  padding: 12px 16px;
  border-radius: 8px;
  margin-bottom: 18px;
  border: 2px solid #7f1d1d;
}
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 18px 20px;
  margin-bottom: 18px;
}
.header-title {
  margin: 0 0 8px 0;
  font-size: 24px;
  color: var(--text);
}
.subtitle {
  color: var(--muted);
  font-size: 14px;
  margin: 0 0 14px 0;
}
.meta-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 10px 16px;
  font-size: 14px;
}
.meta-item strong {
  display: block;
  font-size: 12px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--muted);
}
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
  gap: 14px;
  margin-bottom: 18px;
}
.kpi-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-top: 4px solid var(--accent);
  border-radius: 10px;
  padding: 14px 16px;
}
.kpi-card.kpi-warn {
  border-top-color: var(--warn);
}
.kpi-card.kpi-danger {
  border-top-color: var(--danger);
}
.kpi-card.kpi-ok {
  border-top-color: var(--ok);
}
.kpi-label {
  font-size: 12px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--muted);
  margin-bottom: 4px;
}
.kpi-value {
  font-size: 26px;
  font-weight: 700;
  color: var(--text);
}
.badge {
  display: inline-block;
  padding: 2px 9px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  border: 1px solid transparent;
}
.badge-passive {
  background: var(--ok-bg);
  color: var(--ok);
  border-color: #86efac;
}
.badge-offline {
  background: var(--accent-bg);
  color: var(--accent);
  border-color: #93c5fd;
}
.badge-active {
  background: var(--warn-bg);
  color: var(--warn);
  border-color: #fcd34d;
}
.badge-error {
  background: var(--danger-bg);
  color: var(--danger);
  border-color: #fca5a5;
}
.badge-info {
  background: var(--neutral-bg);
  color: var(--muted);
  border-color: var(--border);
}
h2 {
  margin: 0 0 12px 0;
  font-size: 18px;
  border-bottom: 1px solid var(--border);
  padding-bottom: 8px;
}
h3 {
  margin: 0 0 10px 0;
  font-size: 16px;
}
table {
  width: 100%;
  border-collapse: collapse;
  margin-top: 8px;
  margin-bottom: 10px;
  font-size: 14px;
}
th, td {
  text-align: left;
  padding: 8px 10px;
  border: 1px solid var(--border);
  vertical-align: top;
  word-break: break-word;
}
th {
  background: var(--neutral-bg);
  color: var(--text);
  font-weight: 600;
}
code, pre {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 13px;
}
pre {
  background: var(--neutral-bg);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 12px;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-word;
  margin: 8px 0 0 0;
}
.alert-error {
  background: var(--danger-bg);
  color: var(--danger);
  border: 1px solid #fca5a5;
  border-radius: 6px;
  padding: 8px 12px;
  font-weight: 600;
  margin: 8px 0;
}
.finding-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  margin-bottom: 10px;
}
.finding-badges {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
.pill-list {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 10px;
}
.pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 10px;
  background: var(--neutral-bg);
  border: 1px solid var(--border);
  border-radius: 6px;
  font-size: 13px;
}
ul {
  margin: 6px 0 0 0;
  padding-left: 20px;
}
li {
  margin-bottom: 4px;
}
@media print {
  body {
    background: #ffffff;
    padding: 0;
  }
  .card, .kpi-card {
    break-inside: avoid;
    page-break-inside: avoid;
  }
  .lab-banner {
    -webkit-print-color-adjust: exact;
    print-color-adjust: exact;
  }
  .badge {
    -webkit-print-color-adjust: exact;
    print-color-adjust: exact;
  }
}
"""


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _finding_label_and_class(finding: Finding) -> tuple[str, str]:
    if not finding.passive:
        return "ACTIVE", "badge-active"
    if "offline" in finding.source.lower():
        return "OFFLINE-SAMPLE", "badge-offline"
    return "PASSIVE", "badge-passive"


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


def _compute_kpis(report: ReconReport) -> dict[str, int]:
    dns_records_count = 0
    nameservers: set[str] = set()
    emails_count = int(report.summary.get("emails_count", 0) or 0)
    hosts_count = int(report.summary.get("hosts_count", 0) or 0)
    error_count = 0

    for finding in report.findings:
        if finding.error:
            error_count += 1
        data = finding.data or {}
        if finding.module == "dns_lookup":
            records = data.get("records") or {}
            for rec_type, rec_entry in records.items():
                vals = (rec_entry or {}).get("records") or []
                dns_records_count += len(vals)
                if rec_type == "NS":
                    for ns in vals:
                        nameservers.add(str(ns).strip().lower().rstrip("."))
            dmarc_vals = (data.get("dmarc") or {}).get("records") or []
            dns_records_count += len(dmarc_vals)
        elif finding.module == "whois_lookup":
            inner = data.get("data") if isinstance(data.get("data"), dict) else data
            if isinstance(inner, dict):
                for ns in inner.get("name_servers") or []:
                    nameservers.add(str(ns).strip().lower().rstrip("."))
        elif finding.module == "harvester" and (emails_count == 0 and hosts_count == 0):
            inner = data.get("data") if isinstance(data.get("data"), dict) else data
            if isinstance(inner, dict):
                emails_count += len(inner.get("emails") or [])
                hosts_count += len(inner.get("hosts") or [])

    return {
        "dns_records": dns_records_count,
        "nameservers": len(nameservers),
        "emails": emails_count,
        "hosts": hosts_count,
        "errors": error_count,
    }


def _render_whois_table(data: dict[str, Any]) -> str:
    inner = data.get("data") if isinstance(data.get("data"), dict) else data
    if not isinstance(inner, dict):
        return ""
    fields = (
        ("Domain Name", inner.get("domain_name")),
        ("Registrar", inner.get("registrar")),
        ("Creation Date", inner.get("creation_date")),
        ("Updated Date", inner.get("updated_date")),
        ("Expiry Date", inner.get("expiry_date")),
        ("Registrant Org", inner.get("registrant_org")),
        ("Registrant Country", inner.get("registrant_country")),
        ("DNSSEC", inner.get("dnssec")),
        ("Name Servers", ", ".join(str(x) for x in (inner.get("name_servers") or []))),
        ("Status", ", ".join(str(x) for x in (inner.get("status") or []))),
        ("Emails", ", ".join(str(x) for x in (inner.get("emails") or []))),
    )
    rows = "".join(
        f"<tr><th>{_esc(label)}</th><td>{_esc(val if val else '-')}</td></tr>"
        for label, val in fields
    )
    return f"<table><tbody>{rows}</tbody></table>"


def _render_dns_table(data: dict[str, Any]) -> str:
    records = data.get("records") or {}
    if not isinstance(records, dict):
        return ""
    rows_html: list[str] = []
    for rec_type, entry in records.items():
        if not isinstance(entry, dict):
            continue
        vals = entry.get("records") or []
        rendered_vals = "<br>".join(_esc(v) for v in vals) if vals else "-"
        src = _esc(entry.get("source", "-"))
        status = "OK" if entry.get("available") else "UNAVAILABLE"
        rows_html.append(
            f"<tr><td><code>{_esc(rec_type)}</code></td><td>{rendered_vals}</td>"
            f"<td>{src}</td><td>{_esc(status)}</td></tr>"
        )
    dmarc = data.get("dmarc")
    if isinstance(dmarc, dict):
        d_vals = dmarc.get("records") or []
        rendered_d = "<br>".join(_esc(v) for v in d_vals) if d_vals else "-"
        rows_html.append(
            f"<tr><td><code>_dmarc.TXT</code></td><td>{rendered_d}</td>"
            f"<td>{_esc(dmarc.get('source', '-'))}</td>"
            f"<td>{_esc('OK' if dmarc.get('available') else 'UNAVAILABLE')}</td></tr>"
        )
    table = (
        "<table><thead><tr><th>Record</th><th>Values</th><th>Source</th><th>Status</th></tr></thead>"
        f"<tbody>{''.join(rows_html)}</tbody></table>"
    )
    obs = data.get("observations") or []
    if obs:
        obs_items = "".join(f"<li>{_esc(item)}</li>" for item in obs)
        table += f"<div><strong>Observations:</strong><ul>{obs_items}</ul></div>"
    return table


def _render_harvester_table(data: dict[str, Any]) -> str:
    inner = data.get("data") if isinstance(data.get("data"), dict) else data
    if not isinstance(inner, dict):
        return ""
    rows = []
    for key in ("emails", "hosts", "ips", "urls"):
        vals = inner.get(key) or []
        cell = "<br>".join(_esc(v) for v in vals) if vals else "-"
        rows.append(f"<tr><th>{_esc(key)}</th><td>{len(vals)}</td><td>{cell}</td></tr>")
    return (
        "<table><thead><tr><th>Loại</th><th>Số lượng</th><th>Giá trị</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def _render_portscan_table(data: dict[str, Any]) -> str:
    results = data.get("results") or []
    if not isinstance(results, list) or not results:
        return ""
    rows: list[str] = []
    for entry in results:
        if not isinstance(entry, dict):
            continue
        state = str(entry.get("state", "unknown")).lower()
        badge_cls = "badge-passive" if state == "open" else ("badge-active" if state == "filtered" else "badge-info")
        rows.append(
            f"<tr><td><code>{_esc(entry.get('port'))}</code></td>"
            f"<td><span class='badge {badge_cls}'>{_esc(state)}</span></td>"
            f"<td>{_esc(entry.get('service', 'unknown'))}</td></tr>"
        )
    return (
        "<table><thead><tr><th>Port</th><th>State</th><th>Service</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def _render_finding_body(finding: Finding) -> str:
    data = finding.data or {}
    parts: list[str] = []
    if finding.module == "whois_lookup":
        parts.append(_render_whois_table(data))
    elif finding.module == "dns_lookup":
        parts.append(_render_dns_table(data))
    elif finding.module == "harvester":
        parts.append(_render_harvester_table(data))
    elif finding.module == "port_scan":
        parts.append(_render_portscan_table(data))

    raw_json = json.dumps(data, indent=2, ensure_ascii=False, default=str)
    parts.append(f"<pre>{_esc(raw_json)}</pre>")
    return "".join(parts)


def render(data: ReconReport | dict[str, Any]) -> str:
    """Render a ReconReport or module output dictionary as a self-contained offline HTML dashboard."""
    report = _coerce_report(data)
    has_active = any(not f.passive for f in report.findings)
    kpis = _compute_kpis(report)
    generated_at = report.finished_at or ""

    banner_html = "<div class='lab-banner'>AUTHORIZED LAB ONLY</div>" if has_active else ""

    module_pills: list[str] = []
    for finding in report.findings:
        label, badge_cls = _finding_label_and_class(finding)
        err_badge = " <span class='badge badge-error'>ERROR</span>" if finding.error else ""
        module_pills.append(
            f"<span class='pill'><code>{_esc(finding.module)}</code> "
            f"<span class='badge {badge_cls}'>{_esc(label)}</span>{err_badge}</span>"
        )

    summary_rows = "".join(
        f"<tr><th>{_esc(k)}</th><td><code>{_esc(json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else v)}</code></td></tr>"
        for k, v in (report.summary or {}).items()
    )
    summary_html = (
        f"<table><tbody>{summary_rows}</tbody></table>"
        if summary_rows
        else "<p>Không có dữ liệu tổng hợp.</p>"
    )

    if report.ai_analysis:
        ai = report.ai_analysis
        ai_parts: list[str] = [
            f"<p><strong>Mode:</strong> <span class='badge badge-info'>{_esc(ai.get('mode', 'rule-based'))}</span></p>"
        ]
        if ai.get("note"):
            ai_parts.append(f"<p><strong>Note:</strong> {_esc(ai['note'])}</p>")
        if ai.get("executive_summary"):
            ai_parts.append(f"<p>{_esc(ai['executive_summary'])}</p>")

        risk_items = ai.get("risk_items") or []
        if risk_items:
            r_rows = "".join(
                f"<tr><td><span class='badge badge-active'>{_esc(item.get('severity', 'info'))}</span></td>"
                f"<td><code>{_esc(item.get('ceh_ref', '-'))}</code></td>"
                f"<td>{_esc(item.get('title', ''))}</td>"
                f"<td>{_esc(item.get('evidence', ''))}</td></tr>"
                for item in risk_items
            )
            ai_parts.append(
                "<h3>Risk Items</h3>"
                "<table><thead><tr><th>Severity</th><th>CEH Ref</th><th>Title</th><th>Evidence</th></tr></thead>"
                f"<tbody>{r_rows}</tbody></table>"
            )

        countermeasures = ai.get("countermeasures") or []
        if countermeasures:
            cm_items = "".join(
                f"<li><strong>[{_esc(cm.get('ceh_ref', 'M02'))}]</strong> {_esc(cm.get('action', ''))}</li>"
                if isinstance(cm, dict)
                else f"<li>{_esc(cm)}</li>"
                for cm in countermeasures
            )
            ai_parts.append(f"<h3>Countermeasures</h3><ul>{cm_items}</ul>")

        if ai.get("ai_prompt_template"):
            ai_parts.append(f"<h3>AI Prompt Template</h3><pre>{_esc(ai['ai_prompt_template'])}</pre>")
        ai_html = "".join(ai_parts)
    else:
        ai_html = "<p>Không có dữ liệu phân tích AI.</p>"

    if report.risk_notes:
        risk_notes_html = "<ul>" + "".join(f"<li>{_esc(note)}</li>" for note in report.risk_notes) + "</ul>"
    else:
        risk_notes_html = "<p>Không có ghi chú rủi ro.</p>"

    findings_blocks: list[str] = []
    for idx, finding in enumerate(report.findings, start=1):
        label, badge_cls = _finding_label_and_class(finding)
        error_badge = " <span class='badge badge-error'>ERROR</span>" if finding.error else ""
        error_box = f"<div class='alert-error'>ERROR: {_esc(finding.error)}</div>" if finding.error else ""
        findings_blocks.append(
            f"<section class='card'>"
            f"<div class='finding-head'>"
            f"<h3>{idx}. <code>{_esc(finding.module)}</code> &mdash; {_esc(finding.target)}</h3>"
            f"<div class='finding-badges'>"
            f"<span class='badge {badge_cls}'>{_esc(label)}</span>"
            f"<span class='badge badge-info'>{_esc(finding.category)}</span>"
            f"<span class='badge badge-info'>{_esc(finding.ceh_ref or '-')}</span>"
            f"{error_badge}"
            f"</div></div>"
            f"<div class='meta-grid'>"
            f"<div class='meta-item'><strong>Source</strong><code>{_esc(finding.source)}</code></div>"
            f"<div class='meta-item'><strong>Timestamp</strong><code>{_esc(finding.timestamp)}</code></div>"
            f"<div class='meta-item'><strong>Evidence Path</strong><code>{_esc(finding.evidence_path or '-')}</code></div>"
            f"</div>"
            f"{error_box}"
            f"{_render_finding_body(finding)}"
            f"</section>"
        )

    return f"""<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Recon Report - {_esc(report.target)}</title>
  <style>{_CSS}</style>
</head>
<body>
  <main class="container">
    {banner_html}
    <header class="card">
      <h1 class="header-title">Security Recon Dashboard: <code>{_esc(report.target)}</code></h1>
      <p class="subtitle">CEHv13 Module 02 - Footprinting &amp; Reconnaissance Offline Report</p>
      <div class="meta-grid">
        <div class="meta-item"><strong>Target</strong><code>{_esc(report.target)}</code></div>
        <div class="meta-item"><strong>Scope Snapshot</strong><code>{_esc(report.scope)}</code></div>
        <div class="meta-item"><strong>Started At</strong><code>{_esc(report.started_at)}</code></div>
        <div class="meta-item"><strong>Finished At</strong><code>{_esc(report.finished_at or '')}</code></div>
        <div class="meta-item"><strong>Generated At</strong><code>{_esc(generated_at)}</code></div>
      </div>
      <div class="pill-list">{''.join(module_pills)}</div>
    </header>

    <section class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">DNS Records</div>
        <div class="kpi-value">{_esc(kpis['dns_records'])}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Nameservers</div>
        <div class="kpi-value">{_esc(kpis['nameservers'])}</div>
      </div>
      <div class="kpi-card kpi-warn">
        <div class="kpi-label">Emails</div>
        <div class="kpi-value">{_esc(kpis['emails'])}</div>
      </div>
      <div class="kpi-card kpi-ok">
        <div class="kpi-label">Hosts</div>
        <div class="kpi-value">{_esc(kpis['hosts'])}</div>
      </div>
      <div class="kpi-card {'kpi-danger' if kpis['errors'] else 'kpi-ok'}">
        <div class="kpi-label">Step Errors</div>
        <div class="kpi-value">{_esc(kpis['errors'])}</div>
      </div>
    </section>

    <section class="card">
      <h2>Tổng hợp</h2>
      {summary_html}
    </section>

    <section class="card">
      <h2>Phân tích AI &amp; Countermeasures</h2>
      {ai_html}
    </section>

    <section class="card">
      <h2>Ghi chú rủi ro</h2>
      {risk_notes_html}
    </section>

    <section>
      <h2>Chi tiết phát hiện</h2>
      {''.join(findings_blocks)}
    </section>
  </main>
</body>
</html>
"""


def write(data: ReconReport | dict[str, Any], out_path: str | Path) -> Path:
    """Write offline HTML dashboard report to disk and return the resolved path."""
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render(data), encoding="utf-8")
    return path
