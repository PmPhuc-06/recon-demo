"""Tests for offline email header analyzer, RFC 2047 headers, and path traversal guard."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from recon_demo.active import email_header
from recon_demo.reporting import json_report


def test_email_header_sample_flags_spf_fail() -> None:
    res = email_header.analyze_eml("samples/sample_email.eml")
    assert res["passive"] is True
    assert res["category"] == "system"
    assert res["requires_authorization"] is False
    assert res["auth_summary"]["spf"] == "fail"
    assert len(res["received_chain"]) == 4
    assert any("SPF" in flag for flag in res["flags"])
    assert any("Return-Path" in flag for flag in res["flags"])


def test_email_header_non_ascii_rfc2047_serializes_to_json(tmp_path: Path) -> None:
    eml_path = tmp_path / "utf8_sample.eml"
    eml_path.write_bytes(
        b"From: =?utf-8?B?QuG6o28gbeG6rXQ=?= <sec@example.com>\r\n"
        b"To: analyst@example.com\r\n"
        b"Subject: =?utf-8?B?Q+G6o25oIGLDoW8gYW4gdG/DoG4=?=\r\n"
        b"Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=pass\r\n"
        b"\r\n"
        b"Body\r\n"
    )
    res = email_header.analyze_eml(eml_path, allowed_roots=(tmp_path.resolve(),))
    assert isinstance(res["headers"]["subject"], str)
    assert isinstance(res["headers"]["from"], str)
    dumped = json_report.render(res)
    parsed = json.loads(dumped)
    assert "B\u1ea3o m\u1eadt" in parsed["headers"]["from"]
    assert "C\u1ea3nh b\u00e1o an to\u00e0n" in parsed["headers"]["subject"]


def test_email_header_blocks_path_traversal(tmp_path: Path) -> None:
    outside = tmp_path / "outside.eml"
    outside.write_text("From: a@example.com\n\nhello\n", encoding="utf-8")
    with pytest.raises(PermissionError, match="Path traversal blocked"):
        email_header.analyze_eml(outside)
