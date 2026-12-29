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

_DIG_STATUS_RE = re.compile(r"\bstatus:\s*(\w+)", re.IGNORECASE)
_TXT_QUOTED_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')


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


def _join_txt_segments(raw_value: str) -> str:
    """Extract and concatenate quoted TXT character-strings per RFC 7208 §3.3."""
    segments = _TXT_QUOTED_RE.findall(raw_value)
    if segments:
        return "".join(seg.replace('\\"', '"').replace("\\\\", "\\") for seg in segments)
    return raw_value.strip().strip('"')


def _parse_dig_output(stdout: str, record: str) -> tuple[list[str], str | None, int | None]:
    """Parse `dig +noall +comments +answer` output into (records, status, ttl)."""
    status_match = _DIG_STATUS_RE.search(stdout)
    status = status_match.group(1).upper() if status_match else None
    results: list[str] = []
    ttls: list[int] = []
    rec_upper = record.upper()

    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(";"):
            continue
        parts = line.split(None, 4)
        if len(parts) < 5 or not parts[1].isdigit():
            continue
        ttl_val = int(parts[1])
        rtype = parts[3].upper()
        if rtype != rec_upper:
            continue
        rdata_raw = parts[4]
        value = _join_txt_segments(rdata_raw) if rec_upper == "TXT" else rdata_raw.strip()
        if value and value not in results:
            results.append(value)
        ttls.append(ttl_val)

    ttl = ttls[0] if ttls else None
    return results, status, ttl


def _detect_nslookup_status(stdout: str, stderr: str = "") -> str:
    """Infer DNS response status from nslookup stdout/stderr."""
    combined = f"{stdout}\n{stderr}".lower()
    if "non-existent domain" in combined or "nxdomain" in combined:
        return "NXDOMAIN"
    if "servfail" in combined or "server failed" in combined:
        return "SERVFAIL"
    if "query refused" in combined or "refused" in combined:
        return "REFUSED"
    if "timed out" in combined or "no response from server" in combined:
        return "TIMEOUT"
    return "NOERROR"


def _status_outcome(qname: str, status: str | None) -> tuple[bool, str | None]:
    """Map DNS response status to (available, error) preserving _dmarc NXDOMAIN semantics."""
    normalized = (status or "").upper()
    if normalized == "NOERROR":
        return True, None
    if normalized == "NXDOMAIN":
        if qname.lower().startswith("_dmarc."):
            return True, "NXDOMAIN"
        return False, "NXDOMAIN"
    if normalized:
        return False, normalized
    return False, "UNKNOWN"


def _parse_nslookup_output(stdout: str, qname: str, record: str) -> list[str]:
    results: list[str] = []
    in_answer = False
    target_lower = qname.lower().rstrip(".")
    pending_txt_parts: list[str] | None = None

    def _flush_txt() -> None:
        nonlocal pending_txt_parts
        if pending_txt_parts is None:
            return
        joined = "".join(pending_txt_parts)
        if joined and joined not in results:
            results.append(joined)
        pending_txt_parts = None

    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            # Windows nslookup inserts a blank line between `text =` and the quoted value line.
            continue
        lower = line.lower()

        if record == "TXT" and pending_txt_parts is not None:
            if line.startswith('"'):
                segments = _TXT_QUOTED_RE.findall(line)
                if segments:
                    pending_txt_parts.extend(
                        seg.replace('\\"', '"').replace("\\\\", "\\") for seg in segments
                    )
                else:
                    pending_txt_parts.append(line.strip('"'))
                continue
            _flush_txt()

        if lower.startswith("non-authoritative answer:"):
            in_answer = True
            continue
        if lower.startswith("name:") and target_lower in lower:
            in_answer = True
            continue
        if lower.startswith("server:") or (lower.startswith("address:") and not in_answer):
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
            stripped_val = val.strip()
            if not stripped_val:
                pending_txt_parts = []
            else:
                segments = _TXT_QUOTED_RE.findall(stripped_val)
                if segments:
                    pending_txt_parts = [
                        seg.replace('\\"', '"').replace("\\\\", "\\") for seg in segments
                    ]
                else:
                    cleaned = stripped_val.strip('"')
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

    _flush_txt()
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
                "status": None,
                "ttl": None,
                "command": "offline sample",
                "raw": "",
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
            "status": "NOERROR",
            "ttl": None,
            "command": "offline sample",
            "raw": "\n".join(str(v) for v in values),
            "records": values,
            "error": None,
        }

    dig_args = ["+noall", "+comments", "+answer", qname, rec]
    dig_cmd = " ".join(["dig", *dig_args])
    dig_res = run_tool("dig", dig_args, timeout=10, supports_double_dash=False)
    if dig_res.get("available") and dig_res.get("returncode") == 0:
        dig_stdout = str(dig_res.get("stdout", ""))
        parsed_records, status, ttl = _parse_dig_output(dig_stdout, rec)
        effective_status = status or "NOERROR"
        available, error = _status_outcome(qname, effective_status)
        return {
            "module": "dns_lookup",
            "target": qname,
            "record_type": rec,
            "passive": True,
            "available": available,
            "source": "dig",
            "status": effective_status,
            "ttl": ttl,
            "command": dig_cmd,
            "raw": dig_stdout,
            "records": parsed_records,
            "error": error,
        }

    ns_args = [f"-type={rec}", qname]
    ns_cmd = " ".join(["nslookup", *ns_args])
    ns_res = run_tool(
        "nslookup",
        ns_args,
        timeout=10,
        supports_double_dash=False,
    )
    if ns_res.get("available"):
        ns_stdout = str(ns_res.get("stdout", ""))
        ns_stderr = str(ns_res.get("stderr", ""))
        ns_status = (
            "TIMEOUT"
            if ns_res.get("timed_out")
            else _detect_nslookup_status(ns_stdout, ns_stderr)
        )
        if ns_res.get("returncode") == 0 or ns_status in (
            "NXDOMAIN",
            "SERVFAIL",
            "REFUSED",
            "TIMEOUT",
        ):
            parsed = (
                _parse_nslookup_output(ns_stdout, qname, rec)
                if ns_status == "NOERROR"
                else []
            )
            available, error = _status_outcome(qname, ns_status)
            return {
                "module": "dns_lookup",
                "target": qname,
                "record_type": rec,
                "passive": True,
                "available": available,
                "source": "nslookup",
                "status": ns_status,
                "ttl": None,
                "command": ns_cmd,
                "raw": ns_stdout,
                "records": parsed,
                "error": error,
            }

    if rec in ("A", "AAAA"):
        sock_cmd = f"socket.getaddrinfo({qname!r}, {rec!r})"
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
                "status": "ERROR",
                "ttl": None,
                "command": sock_cmd,
                "raw": "",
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
            "status": "NOERROR",
            "ttl": None,
            "command": sock_cmd,
            "raw": "\n".join(ips),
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
        "status": None,
        "ttl": None,
        "command": "",
        "raw": "",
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
    txt_available: bool = True,
    dmarc_status: str | None = None,
) -> list[str]:
    observations: list[str] = []

    if not txt_available:
        observations.append("SPF not assessed (TXT lookup unavailable or failed).")
    else:
        spf_records = [r for r in txt_records if "v=spf1" in r.lower()]
        if spf_records:
            for spf in spf_records:
                lower_spf = spf.lower()
                if "+all" in lower_spf:
                    observations.append(
                        f"Weak SPF policy detected (+all allows any sender): {spf}"
                    )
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

    if (dmarc_status or "").upper() == "NXDOMAIN":
        observations.append("No DMARC (v=DMARC1) record found at _dmarc subdomain (NXDOMAIN).")
    elif dmarc_available:
        dmarc_valid = [r for r in dmarc_records if "v=dmarc1" in r.lower()]
        if dmarc_valid:
            for dmarc in dmarc_valid:
                observations.append(f"DMARC policy detected: {dmarc}")
        else:
            observations.append("No DMARC (v=DMARC1) record found at _dmarc subdomain.")
    else:
        observations.append("DMARC not assessed (lookup unavailable or failed).")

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
    dmarc_res = _lookup_validated(
        f"_dmarc.{target}", "TXT", offline=offline, original_target=target
    )
    if dmarc_res.get("error"):
        errors["_dmarc.TXT"] = str(dmarc_res["error"])

    txt_entry = record_results.get("TXT", {})
    txt_values = list(txt_entry.get("records", [])) if txt_entry.get("available") else []
    dmarc_values = list(dmarc_res.get("records", [])) if dmarc_res.get("available") else []

    observations = _analyze_txt_and_dmarc(
        txt_records=txt_values,
        dmarc_records=dmarc_values,
        dmarc_available=bool(dmarc_res.get("available")),
        txt_available=bool(txt_entry.get("available")),
        dmarc_status=dmarc_res.get("status"),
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
