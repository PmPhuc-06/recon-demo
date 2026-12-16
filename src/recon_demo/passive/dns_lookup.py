"""Passive DNS lookup module with dig, nslookup, socket, and offline sample support."""

from __future__ import annotations

import json
import re
import socket
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from recon_demo.core.rate_limiter import RateLimiter
from recon_demo.core.safe_exec import run_tool
from recon_demo.core.scope_guard import ScopeGuard
from recon_demo.core.validators import validate_dns_record

DEFAULT_RECORDS: tuple[str, ...] = ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME")

_VERIFICATION_PREFIXES: tuple[tuple[str, str], ...] = (
    ("google-site-verification=", "Google Site Verification"),
    ("ms=", "Microsoft 365 Domain Verification"),
    ("facebook-domain-verification=", "Meta/Facebook Domain Verification"),
    ("apple-domain-verification=", "Apple Domain Verification"),
    ("atlassian-domain-verification=", "Atlassian Domain Verification"),
    ("docusign=", "DocuSign Verification"),
    ("stripe-verification=", "Stripe Verification"),
    ("adobe-idp-site-verification=", "Adobe IDP Verification"),
    ("_globalsign-domain-verification=", "GlobalSign Verification"),
    ("yandex-verification=", "Yandex Verification"),
)


def _sample_dns_path() -> Path:
    repo_candidate = Path(__file__).resolve().parents[3] / "samples" / "sample_dns.json"
    if repo_candidate.is_file():
        return repo_candidate
    return Path.cwd() / "samples" / "sample_dns.json"


def _load_sample_dns() -> dict[str, dict[str, list[str]]]:
    raw = json.loads(_sample_dns_path().read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        return {}
    return raw


def _parse_dig_short(stdout: str) -> list[str]:
    return [line.strip() for line in stdout.splitlines() if line.strip()]


def _parse_nslookup_output(stdout: str, qname: str, record: str) -> list[str]:
    results: list[str] = []
    in_answer = False
    target_lower = qname.lower().rstrip(".")

    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        lower = line.lower()

        if lower.startswith("non-authoritative answer:"):
            in_answer = True
            continue
        if lower.startswith("name:") and target_lower in lower:
            in_answer = True
            continue
        if lower.startswith("server:") or lower.startswith("address:") and not in_answer:
            continue

        if record in ("A", "AAAA") and in_answer:
            if lower.startswith("address:") or lower.startswith("addresses:"):
                _, _, val = line.partition(":")
                for item in val.split(","):
                    cleaned = item.strip()
                    if cleaned and cleaned not in results:
                        results.append(cleaned)
            elif re.match(r"^[0-9a-fA-F:.]+$", line) and line not in results:
                results.append(line)
        elif record == "MX" and "mail exchanger" in lower:
            _, _, val = line.partition("=")
            cleaned = val.strip()
            if cleaned and cleaned not in results:
                results.append(cleaned)
        elif record == "NS" and "nameserver" in lower:
            _, _, val = line.partition("=")
            cleaned = val.strip()
            if cleaned and cleaned not in results:
                results.append(cleaned)
        elif record == "CNAME" and "canonical name" in lower:
            _, _, val = line.partition("=")
            cleaned = val.strip()
            if cleaned and cleaned not in results:
                results.append(cleaned)
        elif record == "TXT" and "text =" in lower:
            _, _, val = line.partition("=")
            cleaned = val.strip().strip('"')
            if cleaned and cleaned not in results:
                results.append(cleaned)
        elif record == "PTR" and "name =" in lower:
            _, _, val = line.partition("=")
            cleaned = val.strip()
            if cleaned and cleaned not in results:
                results.append(cleaned)
        elif record == "SOA" and any(
            prefix in lower for prefix in ("primary name server", "responsible mail addr", "serial")
        ):
            results.append(line)

    if record == "SOA" and results:
        return [" ".join(results)]
    return results


def _socket_resolve(qname: str, record: str) -> list[str]:
    family = socket.AF_INET if record == "A" else socket.AF_INET6
    infos = socket.getaddrinfo(qname, None, family=family)
    ips: list[str] = []
    for _, _, _, _, sockaddr in infos:
        ip_str = str(sockaddr[0]).split("%", 1)[0]
        if ip_str not in ips:
            ips.append(ip_str)
    return ips


def _lookup_validated(
    qname: str,
    rec: str,
    offline: bool,
    original_target: str | None = None,
) -> dict[str, Any]:
    if offline:
        sample_data = _load_sample_dns()
        domain_records = sample_data.get(qname)
        if domain_records is None:
            return {
                "module": "dns_lookup",
                "target": qname,
                "record_type": rec,
                "passive": True,
                "available": False,
                "source": "offline sample",
                "records": [],
                "error": f"No offline sample DNS fixture found for {qname!r}.",
            }
        values = list(domain_records.get(rec, []))
        return {
            "module": "dns_lookup",
            "target": qname,
            "record_type": rec,
            "passive": True,
            "available": True,
            "source": "offline sample",
            "records": values,
            "error": None,
        }

    dig_res = run_tool("dig", ["+short", qname, rec], timeout=10, supports_double_dash=False)
    if dig_res.get("available") and dig_res.get("returncode") == 0:
        return {
            "module": "dns_lookup",
            "target": qname,
            "record_type": rec,
            "passive": True,
            "available": True,
            "source": "dig",
            "records": _parse_dig_short(dig_res.get("stdout", "")),
            "error": None,
        }

    ns_res = run_tool(
        "nslookup",
        [f"-type={rec}", qname],
        timeout=10,
        supports_double_dash=False,
    )
    if ns_res.get("available") and ns_res.get("returncode") == 0:
        parsed = _parse_nslookup_output(ns_res.get("stdout", ""), qname, rec)
        return {
            "module": "dns_lookup",
            "target": qname,
            "record_type": rec,
            "passive": True,
            "available": True,
            "source": "nslookup",
            "records": parsed,
            "error": None,
        }

    if rec in ("A", "AAAA"):
        try:
            ips = _socket_resolve(qname, rec)
        except socket.gaierror as exc:
            return {
                "module": "dns_lookup",
                "target": qname,
                "record_type": rec,
                "passive": True,
                "available": False,
                "source": "socket",
                "records": [],
                "error": str(exc),
            }
        return {
            "module": "dns_lookup",
            "target": qname,
            "record_type": rec,
            "passive": True,
            "available": True,
            "source": "socket",
            "records": ips,
            "error": None,
        }

    target_label = original_target or qname
    return {
        "module": "dns_lookup",
        "target": target_label,
        "record_type": rec,
        "passive": True,
        "available": False,
        "source": "none",
        "records": [],
        "error": (
            f"Neither dig nor nslookup succeeded for {rec} lookup on {qname}; "
            "retry with --offline or install dig/nslookup."
        ),
    }


def lookup(
    domain: str,
    record: str = "A",
    offline: bool = False,
    config_path: str | Path | None = None,
) -> dict[str, Any]:
    """Query a single DNS record type for a passive-scoped domain."""
    target = ScopeGuard(config_path).require_passive(domain)
    rec = validate_dns_record(record)
    return _lookup_validated(target, rec, offline=offline)


def _analyze_txt_and_dmarc(
    txt_records: list[str],
    dmarc_records: list[str],
    dmarc_available: bool,
) -> list[str]:
    observations: list[str] = []

    spf_records = [r for r in txt_records if "v=spf1" in r.lower()]
    if spf_records:
        for spf in spf_records:
            lower_spf = spf.lower()
            if "+all" in lower_spf:
                observations.append(f"Weak SPF policy detected (+all allows any sender): {spf}")
            elif "~all" in lower_spf:
                observations.append(f"SPF softfail policy detected (~all): {spf}")
            elif "-all" in lower_spf:
                observations.append(f"Strict SPF policy detected (-all): {spf}")
            else:
                observations.append(f"SPF record detected: {spf}")
    else:
        observations.append("No SPF (v=spf1) record found in TXT records.")

    for txt in txt_records:
        lower_txt = txt.lower()
        for prefix, label in _VERIFICATION_PREFIXES:
            if lower_txt.startswith(prefix):
                observations.append(f"Domain verification token detected ({label}): {txt}")
                break

    if dmarc_available:
        dmarc_valid = [r for r in dmarc_records if "v=dmarc1" in r.lower()]
        if dmarc_valid:
            for dmarc in dmarc_valid:
                observations.append(f"DMARC policy detected: {dmarc}")
        else:
            observations.append("No DMARC (v=DMARC1) record found at _dmarc subdomain.")
    else:
        observations.append("DMARC lookup unavailable; could not verify _dmarc TXT policy.")

    return observations


def lookup_many(
    domain: str,
    records: Sequence[str] | None = None,
    offline: bool = False,
    config_path: str | Path | None = None,
    rate_limiter: RateLimiter | None = None,
) -> dict[str, Any]:
    """Query multiple DNS record types plus _dmarc TXT and return security observations."""
    guard = ScopeGuard(config_path)
    target = guard.require_passive(domain)
    selected = tuple(validate_dns_record(r) for r in (records or DEFAULT_RECORDS))
    limiter = rate_limiter or RateLimiter(guard.config.requests_per_minute)

    record_results: dict[str, dict[str, Any]] = {}
    errors: dict[str, str] = {}
    sources: list[str] = []

    for rec in selected:
        if not offline:
            limiter.acquire()
        res = _lookup_validated(target, rec, offline=offline)
        record_results[rec] = res
        src = str(res.get("source", ""))
        if src and src not in sources:
            sources.append(src)
        if res.get("error"):
            errors[rec] = str(res["error"])

    if not offline:
        limiter.acquire()
    dmarc_res = _lookup_validated(f"_dmarc.{target}", "TXT", offline=offline, original_target=target)
    if dmarc_res.get("error"):
        errors["_dmarc.TXT"] = str(dmarc_res["error"])

    txt_entry = record_results.get("TXT", {})
    txt_values = list(txt_entry.get("records", [])) if txt_entry.get("available") else []
    dmarc_values = list(dmarc_res.get("records", [])) if dmarc_res.get("available") else []

    observations = _analyze_txt_and_dmarc(
        txt_records=txt_values,
        dmarc_records=dmarc_values,
        dmarc_available=bool(dmarc_res.get("available")),
    )

    return {
        "module": "dns_lookup",
        "target": target,
        "passive": True,
        "source": ", ".join(sources) if sources else "none",
        "records": record_results,
        "dmarc": dmarc_res,
        "observations": observations,
        "errors": errors,
    }
