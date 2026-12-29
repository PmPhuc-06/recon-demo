"""Tests for ScopeGuard passive and active authorization enforcement."""

from __future__ import annotations

import hmac
import socket
from pathlib import Path

import pytest

from recon_demo.core.scope_guard import ScopeGuard


def test_passive_allows_exact_and_subdomain() -> None:
    guard = ScopeGuard()
    assert guard.require_passive("example.com") == "example.com"
    assert guard.require_passive("sub.example.com") == "sub.example.com"
    assert guard.require_passive("a.b.lab.local") == "a.b.lab.local"


@pytest.mark.parametrize("bad_domain", ["evilexample.com", "lab.local.evil.com", "notinscope.org"])
def test_passive_rejects_out_of_scope_domains(bad_domain: str) -> None:
    guard = ScopeGuard()
    with pytest.raises(PermissionError):
        guard.require_passive(bad_domain)


@pytest.mark.parametrize("bad_host", ["-v.example.com", "/etc/passwd", "bad host.example.com", ""])
def test_passive_rejects_invalid_hostnames(bad_host: str) -> None:
    guard = ScopeGuard()
    with pytest.raises(ValueError):
        guard.require_passive(bad_host)


def test_active_requires_authorized_and_token(monkeypatch: pytest.MonkeyPatch) -> None:
    guard = ScopeGuard()
    monkeypatch.setenv("RECON_AUTH_TOKEN", "lab-secret")

    with pytest.raises(PermissionError, match="authorized"):
        guard.require_active("127.0.0.1", authorized=False, token="lab-secret")

    with pytest.raises(PermissionError, match="Invalid authorization token"):
        guard.require_active("127.0.0.1", authorized=True, token="wrong-token")

    monkeypatch.setenv("RECON_AUTH_TOKEN", "")
    with pytest.raises(PermissionError, match="RECON_AUTH_TOKEN"):
        guard.require_active("127.0.0.1", authorized=True, token="lab-secret")


def test_active_uses_hmac_compare_digest(monkeypatch: pytest.MonkeyPatch) -> None:
    guard = ScopeGuard()
    monkeypatch.setenv("RECON_AUTH_TOKEN", "lab-secret")
    called = {"count": 0}
    real_compare = hmac.compare_digest

    def spy_compare(a: bytes, b: bytes) -> bool:
        called["count"] += 1
        return real_compare(a, b)

    monkeypatch.setattr("recon_demo.core.scope_guard.hmac.compare_digest", spy_compare)
    assert guard.require_active("127.0.0.1", authorized=True, token="lab-secret") == "127.0.0.1"
    assert called["count"] == 1


def test_active_rejects_passive_only_domain(monkeypatch: pytest.MonkeyPatch) -> None:
    guard = ScopeGuard()
    monkeypatch.setenv("RECON_AUTH_TOKEN", "lab-secret")
    with pytest.raises(PermissionError):
        guard.require_active("example.com", authorized=True, token="lab-secret")


def test_active_domain_dns_resolution_cidr_check(monkeypatch: pytest.MonkeyPatch) -> None:
    guard = ScopeGuard()
    monkeypatch.setenv("RECON_AUTH_TOKEN", "lab-secret")

    def fake_bad_getaddrinfo(*_args: object, **_kwargs: object) -> list[tuple[object, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 0))]

    monkeypatch.setattr("recon_demo.core.scope_guard.socket.getaddrinfo", fake_bad_getaddrinfo)
    with pytest.raises(PermissionError, match="outside active allowed_cidrs"):
        guard.require_active("lab.local", authorized=True, token="lab-secret")

    def fake_good_getaddrinfo(*_args: object, **_kwargs: object) -> list[tuple[object, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.56.10", 0))]

    monkeypatch.setattr("recon_demo.core.scope_guard.socket.getaddrinfo", fake_good_getaddrinfo)
    assert guard.require_active("lab.local", authorized=True, token="lab-secret") == "192.168.56.10"


def test_scope_guard_accepts_custom_path(tmp_path: Path) -> None:
    cfg = tmp_path / "scopes.yaml"
    cfg.write_text(
        "passive:\n  allowed_domains: [custom.test]\n"
        "active:\n  allowed_domains: [lab.test]\n  allowed_cidrs: [127.0.0.0/8]\n  max_ports: 5\n",
        encoding="utf-8",
    )
    guard = ScopeGuard(cfg)
    assert guard.require_passive("api.custom.test") == "api.custom.test"
    with pytest.raises(PermissionError):
        guard.require_passive("example.com")


def test_passive_ip_allows_scoped_and_rejects_public_or_invalid() -> None:
    guard = ScopeGuard()
    assert guard.require_passive_ip("192.0.2.10") == "192.0.2.10"
    assert guard.require_passive_ip("127.0.0.1") == "127.0.0.1"
    assert guard.require_passive_ip("2001:db8::10") == "2001:db8::10"
    assert guard.require_passive_ip("192.168.56.10") == "192.168.56.10"

    with pytest.raises(PermissionError, match="outside passive allowed_cidrs"):
        guard.require_passive_ip("8.8.8.8")

    with pytest.raises(ValueError):
        guard.require_passive_ip("not-an-ip")
