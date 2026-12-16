"""Authorized lab-only TCP connect port scanner supporting IPv4 and IPv6."""

from __future__ import annotations

import errno
import ipaddress
import socket
import sys
from pathlib import Path
from typing import Any

from recon_demo.core.rate_limiter import RateLimiter
from recon_demo.core.scope_guard import ScopeGuard
from recon_demo.core.validators import parse_ports


def _resolve_service_name(port: int) -> str:
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def _probe_tcp_port(verified_ip: str, port: int, family: int, timeout: float) -> str:
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        addr: tuple[Any, ...] = (verified_ip, port, 0, 0) if family == socket.AF_INET6 else (verified_ip, port)
        sock.connect(addr)
        return "open"
    except (TimeoutError, socket.timeout):
        return "filtered"
    except ConnectionRefusedError:
        return "closed"
    except OSError as exc:
        if exc.errno in (errno.ETIMEDOUT, errno.EHOSTUNREACH, errno.ENETUNREACH):
            return "filtered"
        return "closed"
    finally:
        sock.close()


def scan(
    ip: str,
    ports: str,
    max_ports: int | None = None,
    timeout: float = 0.5,
    *,
    authorized: bool = False,
    token: str | None = None,
    config_path: str | Path | None = None,
    rate_limiter: RateLimiter | None = None,
) -> dict[str, Any]:
    """Perform a bounded TCP connect scan against a lab-authorized target."""
    guard = ScopeGuard(config_path)
    verified_ip = guard.require_active(ip, authorized=authorized, token=token)

    effective_max = guard.config.active_max_ports
    if max_ports is not None:
        if max_ports <= 0:
            raise ValueError("max_ports must be positive.")
        effective_max = min(max_ports, guard.config.active_max_ports)

    port_list = parse_ports(ports, max_ports=effective_max)
    if timeout <= 0:
        raise ValueError("timeout must be positive.")

    ip_obj = ipaddress.ip_address(verified_ip)
    family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
    limiter = rate_limiter or RateLimiter(guard.config.requests_per_minute)

    print("[!] AUTHORIZED LAB ONLY", file=sys.stderr)

    results: list[dict[str, Any]] = []
    for port in port_list:
        limiter.acquire()
        state = _probe_tcp_port(verified_ip, port, family, timeout)
        results.append(
            {
                "port": port,
                "state": state,
                "service": _resolve_service_name(port),
            }
        )

    return {
        "module": "port_scan",
        "target": ip,
        "verified_ip": verified_ip,
        "passive": False,
        "available": True,
        "ceh_ref": "M02-Ch07-PortScan",
        "ports_scanned": port_list,
        "results": results,
        "error": None,
    }
