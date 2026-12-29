"""Tests for rule-based AI analyzer and online fallback."""

from __future__ import annotations

import pytest

from recon_demo import ai_analyzer
from recon_demo.models import Finding


def test_ai_analyzer_rule_based() -> None:
    findings = [
        Finding(
            module="dns_lookup",
            category="network",
            target="example.com",
            source="offline sample",
            passive=True,
            data={
                "records": {
                    "MX": {"available": True, "records": ["10 mail.example.com."]},
                    "NS": {"available": True, "records": ["ns1.example.com."]},
                    "TXT": {"available": True, "records": ["v=spf1 ~all", "google-site-verification=abc"]},
                },
                "dmarc": {"available": True, "records": []},
                "observations": ["Domain verification token detected (Google Site Verification): ..."],
            },
            timestamp="2026-12-15T00:00:00+00:00",
            ceh_ref="M02-Ch07-DNS",
        ),
        Finding(
            module="whois_lookup",
            category="organization",
            target="example.com",
            source="offline sample",
            passive=True,
            data={
                "data": {
                    "dnssec": "unsigned",
                    "emails": ["admin@example.com"],
                    "registrant_org": "Example Org",
                    "status": ["ok"],
                }
            },
            timestamp="2026-12-15T00:00:00+00:00",
            ceh_ref="M02-Ch07-WHOIS",
        ),
        Finding(
            module="harvester",
            category="organization",
            target="example.com",
            source="offline sample",
            passive=True,
            data={"data": {"emails": ["a@example.com"], "hosts": ["www.example.com"]}},
            timestamp="2026-12-15T00:00:00+00:00",
            ceh_ref="M02-Ch11-Automation",
        ),
    ]
    res = ai_analyzer.analyze_findings(findings, "example.com", online=False)
    assert res["mode"] == "rule-based"
    assert res["executive_summary"]
    assert len(res["risk_items"]) >= 4
    assert len(res["countermeasures"]) >= 4
    assert "example.com" in res["ai_prompt_template"]


def test_ai_analyzer_online_fallback_when_env_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RECON_AI_ENDPOINT", raising=False)
    monkeypatch.delenv("RECON_AI_API_KEY", raising=False)
    res = ai_analyzer.analyze_findings([], "example.com", online=True)
    assert res["mode"].startswith("rule-based (fallback:")
    assert "note" in res


def test_ai_analyzer_skips_spf_dmarc_when_lookups_unavailable() -> None:
    findings = [
        Finding(
            module="dns_lookup",
            category="network",
            target="example.com",
            source="nslookup",
            passive=True,
            data={
                "records": {
                    "MX": {"available": True, "records": ["10 mail.example.com."]},
                    "NS": {"available": True, "records": ["a.ns.test.", "b.ns.test."]},
                    "TXT": {"available": False, "status": "SERVFAIL", "records": []},
                },
                "dmarc": {"available": False, "status": "SERVFAIL", "records": []},
                "observations": [],
            },
            timestamp="2026-12-15T00:00:00+00:00",
            ceh_ref="M02-Ch07-DNS",
        )
    ]
    res = ai_analyzer.analyze_findings(findings, "example.com", online=False)
    titles = [item["title"] for item in res["risk_items"]]
    assert "MX records present without SPF policy" not in titles
    assert "DMARC enforcement missing or set to monitor-only" not in titles


def test_ai_analyzer_flags_dmarc_missing_on_nxdomain() -> None:
    findings = [
        Finding(
            module="dns_lookup",
            category="network",
            target="example.com",
            source="nslookup",
            passive=True,
            data={
                "records": {
                    "MX": {"available": True, "records": ["10 mail.example.com."]},
                    "NS": {"available": True, "records": ["a.ns.test.", "b.ns.test."]},
                    "TXT": {"available": True, "status": "NOERROR", "records": ["v=spf1 -all"]},
                },
                "dmarc": {"available": True, "status": "NXDOMAIN", "records": []},
                "observations": [],
            },
            timestamp="2026-12-15T00:00:00+00:00",
            ceh_ref="M02-Ch07-DNS",
        )
    ]
    res = ai_analyzer.analyze_findings(findings, "example.com", online=False)
    titles = [item["title"] for item in res["risk_items"]]
    assert "DMARC enforcement missing or set to monitor-only" in titles
    assert "MX records present without SPF policy" not in titles
