"""Authorized lab-only active DNS query module."""

from __future__ import annotations

import ipaddress
import sys
from pathlib import Path
from typing import Any

from recon_demo.core.safe_exec import run_tool
from recon_demo.core.scope_guard import ScopeGuard
from recon_demo.core.validators import validate_dns_record


def _verify_lab_server(
    guard: ScopeGuard,
    server: str,
    authorized: bool,
    token: str | None,
) -> str:
    return guard.require_active(server, authorized=authorized, token=token)


def query_lab_dns(
    domain: str,
    verified_ip: str | None = None,
    record_type: str = "A",
    server: str | None = None,
    *,
    authorized: bool = False,
    token: str | None = None,
    config_path: str | Path | None = None,
) -> dict[str, Any]:
    """Query a lab DNS server or lab domain after strict active scope authorization."""
    guard = ScopeGuard(config_path)
    resolved_target_ip = guard.require_active(domain, authorized=authorized, token=token)
    rec = validate_dns_record(record_type)

    if verified_ip is not None:
        try:
            vp = ipaddress.ip_address(verified_ip.strip())
        except ValueError as exc:
            raise ValueError(f"Invalid verified_ip: {verified_ip!r}") from exc
        if not any(vp in net for net in guard.config.active_cidrs):
            raise PermissionError(f"verified_ip {verified_ip!r} is outside active allowed_cidrs.")
        target_ip = str(vp)
    else:
        target_ip = resolved_target_ip

    verified_server: str | None = None
    if server is not None:
        verified_server = _verify_lab_server(guard, server, authorized, token)

    print("[!] AUTHORIZED LAB ONLY", file=sys.stderr)

    dns_server = verified_server or target_ip
    dig_args = [f"@{dns_server}", domain.strip().lower(), rec, "+noall", "+answer"]
    dig_res = run_tool("dig", dig_args, timeout=15, supports_double_dash=False)
    if dig_res.get("available"):
        lines = [line.strip() for line in str(dig_res.get("stdout", "")).splitlines() if line.strip()]
        return {
            "module": "dns_active",
            "target": domain.strip().lower(),
            "verified_ip": target_ip,
            "server": dns_server,
            "record_type": rec,
            "passive": False,
            "available": True,
            "source": "dig",
            "ceh_ref": "M02-Ch07-DNS-Active",
            "records": lines,
            "raw": dig_res.get("stdout", ""),
            "error": dig_res.get("error") or (
                dig_res.get("stderr") if dig_res.get("returncode", 0) != 0 else None
            ),
        }

    ns_args = [f"-type={rec}", domain.strip().lower(), dns_server]
    ns_res = run_tool("nslookup", ns_args, timeout=15, supports_double_dash=False)
    if ns_res.get("available"):
        raw_out = str(ns_res.get("stdout", ""))
        lines = [line.strip() for line in raw_out.splitlines() if line.strip()]
        return {
            "module": "dns_active",
            "target": domain.strip().lower(),
            "verified_ip": target_ip,
            "server": dns_server,
            "record_type": rec,
            "passive": False,
            "available": True,
            "source": "nslookup",
            "ceh_ref": "M02-Ch07-DNS-Active",
            "records": lines,
            "raw": raw_out,
            "error": ns_res.get("error") or (
                ns_res.get("stderr") if ns_res.get("returncode", 0) != 0 else None
            ),
        }

    return {
        "module": "dns_active",
        "target": domain.strip().lower(),
        "verified_ip": target_ip,
        "server": dns_server,
        "record_type": rec,
        "passive": False,
        "available": False,
        "source": "none",
        "ceh_ref": "M02-Ch07-DNS-Active",
        "records": [],
        "raw": "",
        "error": "Neither dig nor nslookup is installed.",
    }
