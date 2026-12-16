"""Tests for passive WHOIS parser and lookup modes."""

from __future__ import annotations

from pathlib import Path

import pytest

from recon_demo.passive import whois_lookup


def test_parse_whois_text_sample() -> None:
    sample_text = Path("samples/sample_whois.txt").read_text(encoding="utf-8")
    parsed = whois_lookup.parse_whois_text(sample_text)
    assert parsed["domain_name"] == "example.com"
    assert parsed["registrar"]
    assert parsed["creation_date"]
    assert parsed["updated_date"]
    assert parsed["expiry_date"]
    assert len(parsed["name_servers"]) == 2
    assert len(parsed["status"]) == 3
    assert parsed["registrant_org"]
    assert parsed["registrant_country"] == "US"
    assert parsed["emails"]
    assert parsed["dnssec"] == "signedDelegation"
    assert parsed["raw"]


def test_parse_whois_text_missing_fields_are_none() -> None:
    parsed = whois_lookup.parse_whois_text("")
    assert parsed["domain_name"] is None
    assert parsed["registrar"] is None
    assert parsed["emails"] is None
    assert parsed["name_servers"] == []
    assert parsed["status"] == []


def test_whois_lookup_offline_sample() -> None:
    res = whois_lookup.lookup("example.com", offline=True)
    assert res["available"] is True
    assert res["source"] == "offline sample"
    assert res["data"]["domain_name"] == "example.com"


def test_whois_lookup_fallback_when_binary_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "recon_demo.passive.whois_lookup.run_tool",
        lambda *_args, **_kwargs: {"available": False, "tool": "whois", "error": "not installed"},
    )
    monkeypatch.setattr(
        "recon_demo.passive.whois_lookup._tcp_whois_with_referral",
        lambda _domain: ("Domain Name: EXAMPLE.COM\nRegistrar: MockReg\n", "tcp43:whois.mock"),
    )
    res = whois_lookup.lookup("example.com", offline=False)
    assert res["available"] is True
    assert res["source"] == "tcp43:whois.mock"
    assert res["data"]["registrar"] == "MockReg"
