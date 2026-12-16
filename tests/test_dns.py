"""Tests for passive DNS lookups, SPF/DMARC observations, and tool fallbacks."""

from __future__ import annotations

import pytest

from recon_demo.core.rate_limiter import RateLimiter
from recon_demo.passive import dns_lookup


def test_dns_lookup_many_offline() -> None:
    res = dns_lookup.lookup_many("example.com", offline=True)
    for rec in ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME"):
        assert res["records"][rec]["available"] is True
    assert res["records"]["A"]["records"] == ["192.0.2.10"]
    assert any("SPF" in obs for obs in res["observations"])
    assert any("DMARC" in obs for obs in res["observations"])
    assert any("Verification" in obs for obs in res["observations"])


def test_dns_fallback_nslookup_when_dig_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run_tool(binary_name: str, args: list[str], **_kwargs: object) -> dict[str, object]:
        if binary_name == "dig":
            return {"available": False, "tool": "dig", "error": "not installed"}
        if binary_name == "nslookup":
            return {
                "available": True,
                "tool": "nslookup",
                "returncode": 0,
                "stdout": (
                    "Server:  dns.local\nAddress:  127.0.0.1\n\n"
                    "Non-authoritative answer:\n"
                    "Name:    example.com\n"
                    "Address:  192.0.2.55\n"
                ),
                "stderr": "",
                "error": None,
            }
        raise AssertionError(f"Unexpected binary: {binary_name}")

    monkeypatch.setattr("recon_demo.passive.dns_lookup.run_tool", fake_run_tool)
    res = dns_lookup.lookup("example.com", "A", offline=False)
    assert res["available"] is True
    assert res["source"] == "nslookup"
    assert res["records"] == ["192.0.2.55"]


def test_dns_lookup_many_respects_rate_limiter_online(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "recon_demo.passive.dns_lookup.run_tool",
        lambda binary, *_a, **_kw: (
            {"available": True, "tool": binary, "returncode": 0, "stdout": "192.0.2.10\n", "stderr": "", "error": None}
            if binary == "dig"
            else {"available": False, "tool": binary, "error": "not installed"}
        ),
    )
    res = dns_lookup.lookup_many(
        "example.com",
        records=("A", "TXT"),
        offline=False,
        rate_limiter=RateLimiter(6000),
    )
    assert res["records"]["A"]["records"] == ["192.0.2.10"]
