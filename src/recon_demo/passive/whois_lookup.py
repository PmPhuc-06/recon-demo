"""Passive WHOIS lookup with CLI wrapper, TCP/43 fallback, and offline sample support."""

from __future__ import annotations

import re
import socket
from pathlib import Path
from typing import Any

from recon_demo.core.safe_exec import MAX_STDOUT_CHARS, run_tool
from recon_demo.core.scope_guard import ScopeGuard
from recon_demo.core.validators import is_valid_hostname

MAX_WHOIS_BYTES = 65536
WHOIS_TIMEOUT = 5.0

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_NOT_FOUND_RE = re.compile(
    r"(?im)^\s*(no match|not found|no entries found|domain not found)"
)
_REDACTED_RE = re.compile(r"redacted|privacy", re.IGNORECASE)

_SCALAR_FIELD_MAP: dict[str, str] = {
    "domain name": "domain_name",
    "domain": "domain_name",
    "registry domain id": "registry_domain_id",
    "domain id": "registry_domain_id",
    "registrar": "registrar",
    "sponsoring registrar": "registrar",
    "creation date": "creation_date",
    "created on": "creation_date",
    "created": "creation_date",
    "registration time": "creation_date",
    "updated date": "updated_date",
    "last updated on": "updated_date",
    "updated": "updated_date",
    "registry expiry date": "expiry_date",
    "registrar registration expiration date": "expiry_date",
    "expiration date": "expiry_date",
    "expiry date": "expiry_date",
    "paid-till": "expiry_date",
    "registrant name": "registrant_name",
    "registrant": "registrant_name",
    "registrant organization": "registrant_org",
    "registrant org": "registrant_org",
    "orgname": "registrant_org",
    "organization": "registrant_org",
    "registrant country": "registrant_country",
    "country": "registrant_country",
    "registrant email": "registrant_email",
    "registrant phone": "registrant_phone",
    "registrant telephone": "registrant_phone",
    "dnssec": "dnssec",
}

_LIST_KEYS_NS = frozenset({"name server", "nserver", "nameserver"})
_LIST_KEYS_STATUS = frozenset({"domain status", "status"})


def _sample_whois_path() -> Path:
    repo_candidate = Path(__file__).resolve().parents[3] / "samples" / "sample_whois.txt"
    if repo_candidate.is_file():
        return repo_candidate
    return Path.cwd() / "samples" / "sample_whois.txt"


def _append_unique(items: list[str], value: str) -> None:
    if value and value not in items:
        items.append(value)


def parse_whois_text(text: str) -> dict[str, Any]:
    """Parse key WHOIS attributes from raw WHOIS output text."""
    result: dict[str, Any] = {
        "domain_name": None,
        "registry_domain_id": None,
        "registrar": None,
        "creation_date": None,
        "updated_date": None,
        "expiry_date": None,
        "name_servers": [],
        "status": [],
        "registrant_name": None,
        "registrant_org": None,
        "registrant_country": None,
        "registrant_email": None,
        "registrant_phone": None,
        "redacted_fields": [],
        "emails": None,
        "dnssec": None,
        "raw": text[:MAX_STDOUT_CHARS],
    }

    name_servers: list[str] = []
    statuses: list[str] = []
    emails: list[str] = []
    redacted_fields: list[str] = []

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("%", "#", ">>>")):
            continue
        if ":" not in line:
            continue

        key_raw, _, val_raw = line.partition(":")
        key = key_raw.strip().lower()
        val = val_raw.strip()
        if not val:
            continue

        if key in _LIST_KEYS_NS:
            _append_unique(name_servers, val.split()[0].lower().rstrip("."))
        elif key in _LIST_KEYS_STATUS:
            _append_unique(statuses, val.split()[0])
        elif key in _SCALAR_FIELD_MAP:
            field_name = _SCALAR_FIELD_MAP[key]
            if field_name.startswith("registrant") and _REDACTED_RE.search(val):
                _append_unique(redacted_fields, field_name)
                continue
            if result[field_name] is None:
                result[field_name] = val.lower() if field_name == "domain_name" else val

    for match in _EMAIL_RE.findall(text):
        _append_unique(emails, match.lower())

    result["name_servers"] = name_servers
    result["status"] = statuses
    result["redacted_fields"] = redacted_fields
    result["emails"] = emails if emails else None
    return result


def _tcp_whois_query(server: str, query: str) -> str:
    if not is_valid_hostname(server):
        raise ValueError(f"Invalid WHOIS server hostname: {server!r}")

    chunks: list[bytes] = []
    total_bytes = 0
    with socket.create_connection((server, 43), timeout=WHOIS_TIMEOUT) as sock:
        sock.settimeout(WHOIS_TIMEOUT)
        sock.sendall(f"{query}\r\n".encode("ascii"))
        while total_bytes < MAX_WHOIS_BYTES:
            chunk = sock.recv(min(4096, MAX_WHOIS_BYTES - total_bytes))
            if not chunk:
                break
            chunks.append(chunk)
            total_bytes += len(chunk)

    return b"".join(chunks).decode("utf-8", errors="replace")


def _extract_referral_server(iana_text: str) -> str | None:
    for line in iana_text.splitlines():
        stripped = line.strip()
        lower = stripped.lower()
        if lower.startswith(("refer:", "whois:")):
            _, _, server = stripped.partition(":")
            candidate = server.strip().lower()
            if is_valid_hostname(candidate):
                return candidate
    return None


def _tcp_whois_with_referral(domain: str) -> tuple[str, str]:
    iana_text = _tcp_whois_query("whois.iana.org", domain)
    referral = _extract_referral_server(iana_text)
    if not referral or referral == "whois.iana.org":
        raise ValueError(f"No WHOIS answer via IANA referral for {domain}")
    referral_text = _tcp_whois_query(referral, domain)
    if not referral_text.strip():
        raise ValueError(f"No WHOIS answer via IANA referral for {domain}")
    return referral_text, f"tcp43:{referral}"


def _build_whois_result(target: str, raw_text: str, source: str) -> dict[str, Any]:
    if _NOT_FOUND_RE.search(raw_text):
        return {
            "module": "whois_lookup",
            "target": target,
            "passive": True,
            "available": False,
            "source": source,
            "data": None,
            "error": "domain not found",
        }
    return {
        "module": "whois_lookup",
        "target": target,
        "passive": True,
        "available": True,
        "source": source,
        "data": parse_whois_text(raw_text),
        "error": None,
    }


def lookup(
    domain: str,
    offline: bool = False,
    config_path: str | Path | None = None,
) -> dict[str, Any]:
    """Perform a passive WHOIS lookup using sample data, CLI whois, or TCP/43 fallback."""
    target = ScopeGuard(config_path).require_passive(domain)

    if offline:
        sample_path = _sample_whois_path()
        text = sample_path.read_text(encoding="utf-8")
        parsed = parse_whois_text(text)
        sample_domain = (parsed.get("domain_name") or "").strip().lower().rstrip(".")
        target_norm = target.strip().lower().rstrip(".")
        if sample_domain != target_norm:
            return {
                "module": "whois_lookup",
                "target": target,
                "passive": True,
                "available": False,
                "source": "offline sample",
                "data": None,
                "error": f"No offline WHOIS fixture for {target!r}",
            }
        return {
            "module": "whois_lookup",
            "target": target,
            "passive": True,
            "available": True,
            "source": "offline sample",
            "data": parsed,
            "error": None,
        }

    cli_res = run_tool(
        "whois",
        [target],
        timeout=15,
        supports_double_dash=True,
        max_stdout=MAX_WHOIS_BYTES,
    )
    if cli_res.get("available") and cli_res.get("returncode") == 0 and cli_res.get("stdout", "").strip():
        return _build_whois_result(target, cli_res["stdout"], "whois")

    if not cli_res.get("available"):
        try:
            raw_text, source = _tcp_whois_with_referral(target)
        except (OSError, ValueError) as exc:
            return {
                "module": "whois_lookup",
                "target": target,
                "passive": True,
                "available": False,
                "source": "whois",
                "data": None,
                "error": f"whois binary not installed and TCP/43 fallback failed ({exc}); use --offline",
            }
        if raw_text.strip():
            return _build_whois_result(target, raw_text, source)

    return {
        "module": "whois_lookup",
        "target": target,
        "passive": True,
        "available": False,
        "source": "whois",
        "data": None,
        "error": cli_res.get("error") or cli_res.get("stderr") or "whois lookup failed; try --offline",
    }
