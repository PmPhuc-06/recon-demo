"""Tests for JSON, Markdown, and offline HTML report rendering."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from recon_demo.models import Finding, ReconReport
from recon_demo.reporting import html_report, json_report, markdown_report


def _sample_report(*, passive: bool = True, inject_xss: bool = False) -> ReconReport:
    payload = "<script>alert(1)</script>" if inject_xss else "clean"
    backticks = "code ``` nested ```` block"
    finding = Finding(
        module="port_scan" if not passive else "dns_lookup",
        category="network",
        target="127.0.0.1" if not passive else "example.com",
        source="offline sample" if passive else "tcp_connect",
        passive=passive,
        data={"note": payload, "snippet": backticks},
        timestamp="2026-12-15T10:00:00+00:00",
        ceh_ref="M02-Ch07-DNS",
        error=payload if inject_xss else None,
    )
    return ReconReport(
        target=payload if inject_xss else "example.com",
        scope="active" if not passive else "passive",
        findings=[finding],
        started_at="2026-12-15T10:00:00+00:00",
        finished_at="2026-12-15T10:00:05+00:00",
        summary={"total_findings": 1, "note": payload},
        risk_notes=[payload],
        ai_analysis={
            "mode": "rule-based",
            "executive_summary": payload,
            "risk_items": [],
            "countermeasures": [],
        },
    )


def test_json_schema_version_and_roundtrip(tmp_path: Path) -> None:
    report = _sample_report()
    out_file = tmp_path / "rep.json"
    json_report.write(report, out_file)

    raw = json.loads(out_file.read_text(encoding="utf-8"))
    assert raw["schema_version"] == 1
    assert raw["generated_at"] == report.finished_at

    loaded = json_report.load_report(out_file)
    assert loaded.finished_at == report.finished_at
    assert loaded.generated_at == report.finished_at
    assert loaded.target == report.target


def test_load_report_data_supports_module_output_dict(tmp_path: Path) -> None:
    module_payload = {
        "module": "whois_lookup",
        "target": "example.com",
        "passive": True,
        "source": "offline sample",
        "data": {"registrar": "Example Registrar"},
        "error": None,
    }
    module_file = tmp_path / "whois.json"
    module_file.write_text(json.dumps(module_payload), encoding="utf-8")

    loaded = json_report.load_report_data(module_file)
    assert isinstance(loaded, dict)
    assert loaded["module"] == "whois_lookup"

    md = markdown_report.render(loaded)
    html = html_report.render(loaded)
    assert "whois_lookup" in md
    assert "Example Registrar" in md
    assert "whois_lookup" in html
    assert "Example Registrar" in html


def test_json_single_module_active_sets_authorization_banner() -> None:
    active_module = {
        "module": "port_scan",
        "target": "127.0.0.1",
        "passive": False,
        "results": [{"port": 8080, "state": "open", "service": "unknown"}],
        "error": None,
    }

    payload = json_report.to_payload(active_module)
    assert payload["has_active"] is True
    assert payload["authorization_banner"] == "AUTHORIZED LAB ONLY"
    assert "AUTHORIZED LAB ONLY" in json_report.render(active_module)
    assert "AUTHORIZED LAB ONLY" in markdown_report.render(active_module)
    assert "AUTHORIZED LAB ONLY" in html_report.render(active_module)


def test_single_module_dns_active_uses_network_category() -> None:
    active_dns = {
        "module": "dns_active",
        "target": "localhost",
        "passive": False,
        "source": "nslookup",
        "records": ["Address: 127.0.0.1"],
        "error": None,
    }
    html = html_report.render(active_dns)
    md = markdown_report.render(active_dns)
    assert "AUTHORIZED LAB ONLY" in html
    assert "<span class='badge badge-info'>network</span>" in html
    assert "**Category:** `network`" in md


def test_load_report_rejects_invalid_json_and_schema(tmp_path: Path) -> None:
    invalid_json = tmp_path / "invalid.json"
    invalid_json.write_text("{not-json", encoding="utf-8")
    with pytest.raises(ValueError):
        json_report.load_report_data(invalid_json)

    unknown_object = tmp_path / "unknown.json"
    unknown_object.write_text(json.dumps({"foo": "bar"}), encoding="utf-8")
    with pytest.raises(ValueError):
        json_report.load_report_data(unknown_object)

    incomplete_report = tmp_path / "incomplete.json"
    incomplete_report.write_text(
        json.dumps({"target": "example.com", "findings": []}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        json_report.load_report(incomplete_report)


def test_html_escapes_script_and_renders_lab_banner() -> None:
    report = _sample_report(passive=False, inject_xss=True)
    rendered = html_report.render(report)
    assert "<script>" not in rendered.lower()
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rendered
    assert "AUTHORIZED LAB ONLY" in rendered


def test_markdown_dynamic_backtick_fence_and_stable_generated_at() -> None:
    report = _sample_report(passive=False, inject_xss=True)
    md1 = markdown_report.render(report)
    html1 = html_report.render(report)
    time.sleep(0.05)
    md2 = markdown_report.render(report)
    html2 = html_report.render(report)

    assert md1 == md2
    assert html1 == html2
    assert "`````json" in md1
    assert "AUTHORIZED LAB ONLY" in md1
    assert report.finished_at is not None and report.finished_at in md1
