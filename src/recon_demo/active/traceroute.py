"""Authorized lab-only traceroute wrapper for Windows and POSIX."""

from __future__ import annotations

import platform
import re
import sys
from pathlib import Path
from typing import Any

from recon_demo.core.safe_exec import run_tool
from recon_demo.core.scope_guard import ScopeGuard

_HOP_LINE_RE = re.compile(r"^\s*(\d+)\s+(.*)$")
_RTT_RE = re.compile(r"(\d+(?:\.\d+)?)\s*ms", re.IGNORECASE)
_ADDR_RE = re.compile(r"([0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9a-fA-F:]{3,})")


def _parse_hops(raw_output: str) -> list[dict[str, Any]]:
    hops: list[dict[str, Any]] = []
    for line in raw_output.splitlines():
        match = _HOP_LINE_RE.match(line)
        if not match:
            continue
        hop_num = int(match.group(1))
        rest = match.group(2)
        rtts = [float(val) for val in _RTT_RE.findall(rest)]
        addr_match = _ADDR_RE.search(rest)
        address = addr_match.group(1) if addr_match else None
        hops.append(
            {
                "hop": hop_num,
                "address": address,
                "rtt_ms": rtts,
            }
        )
    return hops


def run(
    ip: str,
    *,
    authorized: bool = False,
    token: str | None = None,
    config_path: str | Path | None = None,
) -> dict[str, Any]:
    """Run traceroute/tracert against a lab-authorized target and return parsed hops + raw output."""
    guard = ScopeGuard(config_path)
    verified_ip = guard.require_active(ip, authorized=authorized, token=token)

    print("[!] AUTHORIZED LAB ONLY", file=sys.stderr)

    is_windows = platform.system().lower() == "windows"
    if is_windows:
        res = run_tool("tracert", ["-d", verified_ip], timeout=60, supports_double_dash=False)
    else:
        res = run_tool("traceroute", ["-n", verified_ip], timeout=60, supports_double_dash=True)

    raw_output = str(res.get("stdout", ""))
    return {
        "module": "traceroute",
        "target": ip,
        "verified_ip": verified_ip,
        "passive": False,
        "available": bool(res.get("available")),
        "tool": res.get("tool"),
        "ceh_ref": "M02-Ch07-Traceroute",
        "hops": _parse_hops(raw_output) if raw_output else [],
        "raw": raw_output,
        "error": res.get("error") or (res.get("stderr") if res.get("returncode", 0) != 0 else None),
    }
