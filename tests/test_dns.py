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
    dig_outputs = {
        "A": (
            ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n"
            "example.com. 300 IN A 192.0.2.10\n"
        ),
        "TXT": (
            ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 2\n"
            'example.com. 300 IN TXT "v=spf1 " "-all"\n'
        ),
    }

    def fake_run_tool(binary: str, args: list[str], **_kw: object) -> dict[str, object]:
        if binary == "dig":
            rec = args[-1]
            return {
                "available": True,
                "tool": binary,
                "returncode": 0,
                "stdout": dig_outputs.get(rec, ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 3\n"),
                "stderr": "",
                "error": None,
            }
        return {"available": False, "tool": binary, "error": "not installed"}

    monkeypatch.setattr("recon_demo.passive.dns_lookup.run_tool", fake_run_tool)
    res = dns_lookup.lookup_many(
        "example.com",
        records=("A", "TXT"),
        offline=False,
        rate_limiter=RateLimiter(6000),
    )
    assert res["records"]["A"]["records"] == ["192.0.2.10"]
    assert res["records"]["A"]["status"] == "NOERROR"
    assert res["records"]["A"]["ttl"] == 300
    assert res["records"]["TXT"]["records"] == ["v=spf1 -all"]


def test_nslookup_windows_multiline_txt_parsing(monkeypatch: pytest.MonkeyPatch) -> None:
    windows_txt_out = (
        "Server:  dns.google\n"
        "Address:  8.8.8.8\n\n"
        "example.com\ttext =\n\n"
        '\t"_k2n1y4vw3qtb4skdx9e7dxt97qrmmq9"\n'
        "example.com\ttext =\n\n"
        '\t"v=spf1 "\n'
        '\t"-all"\n'
    )

    def fake_run_tool(binary: str, _args: list[str], **_kw: object) -> dict[str, object]:
        if binary == "dig":
            return {"available": False, "tool": "dig", "error": "not installed"}
        return {
            "available": True,
            "tool": "nslookup",
            "returncode": 0,
            "stdout": windows_txt_out,
            "stderr": "Non-authoritative answer:\n",
            "error": None,
        }

    monkeypatch.setattr("recon_demo.passive.dns_lookup.run_tool", fake_run_tool)
    res = dns_lookup.lookup("example.com", "TXT", offline=False)
    assert res["available"] is True
    assert res["status"] == "NOERROR"
    assert "_k2n1y4vw3qtb4skdx9e7dxt97qrmmq9" in res["records"]
    assert "v=spf1 -all" in res["records"]


def test_nslookup_nxdomain_and_dmarc_semantics(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run_tool(binary: str, args: list[str], **_kw: object) -> dict[str, object]:
        if binary == "dig":
            return {"available": False, "tool": "dig", "error": "not installed"}
        qname = args[-1]
        if qname.startswith("_dmarc."):
            return {
                "available": True,
                "tool": "nslookup",
                "returncode": 1,
                "stdout": "Server: dns.google\n",
                "stderr": "*** dns.google can't find _dmarc.example.com: Non-existent domain\n",
                "error": None,
            }
        return {
            "available": True,
            "tool": "nslookup",
            "returncode": 1,
            "stdout": "",
            "stderr": "*** dns.google can't find example.com: Server failed\n",
            "error": None,
        }

    monkeypatch.setattr("recon_demo.passive.dns_lookup.run_tool", fake_run_tool)
    res = dns_lookup.lookup_many(
        "example.com",
        records=("TXT",),
        offline=False,
        rate_limiter=RateLimiter(6000),
    )
    assert res["records"]["TXT"]["available"] is False
    assert res["records"]["TXT"]["status"] == "SERVFAIL"
    assert res["dmarc"]["available"] is True
    assert res["dmarc"]["status"] == "NXDOMAIN"
    assert any("SPF not assessed" in obs for obs in res["observations"])
    assert any("NXDOMAIN" in obs for obs in res["observations"])
