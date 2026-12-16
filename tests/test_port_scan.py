"""Tests for authorized lab-only TCP port scanner using real loopback sockets."""

from __future__ import annotations

import socket

import pytest

from recon_demo.active import port_scan
from recon_demo.core.rate_limiter import RateLimiter


def test_port_scan_detects_open_and_closed_loopback_ports(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RECON_AUTH_TOKEN", "lab-token")

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    open_port = srv.getsockname()[1]

    tmp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tmp.bind(("127.0.0.1", 0))
    closed_port = tmp.getsockname()[1]
    tmp.close()

    try:
        res = port_scan.scan(
            "127.0.0.1",
            f"{open_port},{closed_port}",
            timeout=3.0,
            authorized=True,
            token="lab-token",
            rate_limiter=RateLimiter(6000),
        )
    finally:
        srv.close()

    states = {entry["port"]: entry["state"] for entry in res["results"]}
    assert res["passive"] is False
    assert res["verified_ip"] == "127.0.0.1"
    assert states[open_port] == "open"
    assert states[closed_port] == "closed"
