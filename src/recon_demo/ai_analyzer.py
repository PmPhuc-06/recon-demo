"""AI and rule-based reconnaissance finding analyzer (CEHv13 Module 02 Ch.7 & Ch.11)."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Sequence
from typing import Any

from recon_demo.models import Finding

AI_TIMEOUT_SECONDS = 15.0
MAX_AI_RESPONSE_BYTES = 131072


def _as_dict(item: Finding | dict[str, Any]) -> dict[str, Any]:
    if isinstance(item, Finding):
        return item.to_dict()
    return dict(item)


def _extract_dns_insights(
    data: dict[str, Any],
    risk_items: list[dict[str, str]],
    countermeasures: list[dict[str, str]],
    stats: dict[str, Any],
) -> None:
    records = data.get("records") or {}
    observations = data.get("observations") or []
    mx_records = (records.get("MX") or {}).get("records") or []
    ns_records = (records.get("NS") or {}).get("records") or []
    txt_entry = records.get("TXT") or {}
    dmarc_entry = data.get("dmarc") or {}
    txt_records = txt_entry.get("records") or []
    dmarc_records = dmarc_entry.get("records") or []
    txt_ok = bool(txt_entry.get("available"))
    dmarc_status = str(dmarc_entry.get("status") or "").upper()
    dmarc_ok = bool(dmarc_entry.get("available")) or dmarc_status == "NXDOMAIN"

    stats["mx_count"] = len(mx_records)
    stats["ns_count"] = len(ns_records)

    if len(ns_records) == 1:
        risk_items.append(
            {
                "title": "Single authoritative name server detected",
                "severity": "low",
                "ceh_ref": "M02-Ch07-DNS",
                "evidence": f"NS={ns_records}",
            }
        )
        countermeasures.append(
            {
                "ceh_ref": "M02-Ch07-DNS",
                "action": "Deploy geographically redundant secondary DNS name servers.",
            }
        )

    if mx_records:
        stats["has_mx"] = True
        spf_text = " ".join(str(x) for x in txt_records).lower()
        dmarc_text = " ".join(str(x) for x in dmarc_records).lower()
        if txt_ok:
            if "v=spf1" not in spf_text:
                risk_items.append(
                    {
                        "title": "MX records present without SPF policy",
                        "severity": "medium",
                        "ceh_ref": "M02-Ch07-DNS",
                        "evidence": f"MX={mx_records}",
                    }
                )
                countermeasures.append(
                    {
                        "ceh_ref": "M02-Ch07-DNS",
                        "action": "Publish a strict SPF TXT record ending with -all for mail domains.",
                    }
                )
            elif "+all" in spf_text or "~all" in spf_text:
                risk_items.append(
                    {
                        "title": "Permissive SPF policy detected",
                        "severity": "medium",
                        "ceh_ref": "M02-Ch07-DNS",
                        "evidence": "SPF uses +all or ~all",
                    }
                )
                countermeasures.append(
                    {
                        "ceh_ref": "M02-Ch07-DNS",
                        "action": "Tighten SPF policy from ~all/+all to -all after validating authorized senders.",
                    }
                )

        if dmarc_ok and ("v=dmarc1" not in dmarc_text or "p=none" in dmarc_text):
            risk_items.append(
                {
                    "title": "DMARC enforcement missing or set to monitor-only",
                    "severity": "medium",
                    "ceh_ref": "M02-Ch07-DNS",
                    "evidence": f"DMARC={dmarc_records or 'missing'}",
                }
            )
            countermeasures.append(
                {
                    "ceh_ref": "M02-Ch07-DNS",
                    "action": "Configure _dmarc TXT record with p=quarantine or p=reject and RUA reporting.",
                }
            )

    for obs in observations:
        if "verification token" in str(obs).lower():
            risk_items.append(
                {
                    "title": "Third-party SaaS verification tokens exposed in DNS TXT",
                    "severity": "info",
                    "ceh_ref": "M02-Ch07-DNS",
                    "evidence": str(obs),
                }
            )
            countermeasures.append(
                {
                    "ceh_ref": "M02-Ch07-DNS",
                    "action": "Remove stale TXT verification tokens after domain ownership checks complete.",
                }
            )
            break


def _extract_whois_insights(
    data: dict[str, Any],
    risk_items: list[dict[str, str]],
    countermeasures: list[dict[str, str]],
    stats: dict[str, Any],
) -> None:
    whois_data = data.get("data") if isinstance(data.get("data"), dict) else data
    if not isinstance(whois_data, dict):
        return

    dnssec = whois_data.get("dnssec")
    emails = whois_data.get("emails") or []
    registrant_org = whois_data.get("registrant_org")
    expiry_date = whois_data.get("expiry_date")
    statuses = whois_data.get("status") or []

    stats["expiry_date"] = expiry_date
    if dnssec and "unsigned" in str(dnssec).lower():
        risk_items.append(
            {
                "title": "DNSSEC is unsigned",
                "severity": "medium",
                "ceh_ref": "M02-Ch07-WHOIS",
                "evidence": f"DNSSEC={dnssec}",
            }
        )
        countermeasures.append(
            {
                "ceh_ref": "M02-Ch07-WHOIS",
                "action": "Enable DNSSEC signing at the registrar and authoritative DNS provider.",
            }
        )

    if emails or registrant_org:
        risk_items.append(
            {
                "title": "WHOIS exposes organization or contact email metadata",
                "severity": "low",
                "ceh_ref": "M02-Ch07-WHOIS",
                "evidence": f"org={registrant_org}, emails={len(emails)}",
            }
        )
        countermeasures.append(
            {
                "ceh_ref": "M02-Ch07-WHOIS",
                "action": "Enable registrar WHOIS privacy/redaction and use role-based alias emails.",
            }
        )

    status_joined = " ".join(str(s).lower() for s in statuses)
    if statuses and "clienttransferprohibited" not in status_joined:
        risk_items.append(
            {
                "title": "Registrar transfer lock status not observed",
                "severity": "medium",
                "ceh_ref": "M02-Ch07-WHOIS",
                "evidence": f"status={statuses}",
            }
        )
        countermeasures.append(
            {
                "ceh_ref": "M02-Ch07-WHOIS",
                "action": "Enable registrar transfer lock (clientTransferProhibited) and MFA on registrar accounts.",
            }
        )


def _extract_harvester_insights(
    data: dict[str, Any],
    risk_items: list[dict[str, str]],
    countermeasures: list[dict[str, str]],
    stats: dict[str, Any],
) -> None:
    payload = data.get("data") if isinstance(data.get("data"), dict) else data
    if not isinstance(payload, dict):
        return

    emails = payload.get("emails") or []
    hosts = payload.get("hosts") or []
    stats["harvested_emails"] = len(emails)
    stats["harvested_hosts"] = len(hosts)

    if emails:
        risk_items.append(
            {
                "title": "Public email addresses harvested from OSINT sources",
                "severity": "medium",
                "ceh_ref": "M02-Ch11-Automation",
                "evidence": f"{len(emails)} email(s): {', '.join(str(e) for e in emails[:5])}",
            }
        )
        countermeasures.append(
            {
                "ceh_ref": "M02-Ch11-Automation",
                "action": "Conduct phishing awareness training and enforce MFA/FIDO2 for exposed accounts.",
            }
        )

    if hosts:
        risk_items.append(
            {
                "title": "Public hostnames/subdomains enumerated via OSINT",
                "severity": "info",
                "ceh_ref": "M02-Ch11-Automation",
                "evidence": f"{len(hosts)} host(s): {', '.join(str(h) for h in hosts[:5])}",
            }
        )
        countermeasures.append(
            {
                "ceh_ref": "M02-Ch11-Automation",
                "action": "Audit external attack surface inventory and decommission unused subdomains.",
            }
        )


def _dedupe_countermeasures(items: list[dict[str, str]]) -> list[dict[str, str]]:
    seen: set[tuple[str, str]] = set()
    result: list[dict[str, str]] = []
    for item in items:
        key = (item.get("ceh_ref", ""), item.get("action", ""))
        if key not in seen:
            seen.add(key)
            result.append(item)
    return result


def _build_prompt_template(
    target: str,
    stats: dict[str, Any],
    risk_items: list[dict[str, str]],
) -> str:
    risk_lines = [
        f"- [{item['severity'].upper()}] ({item['ceh_ref']}) {item['title']}: {item['evidence']}"
        for item in risk_items
    ]
    risk_block = "\n".join(risk_lines) if risk_lines else "- No high-risk passive indicators detected."
    return (
        "Role: Defensive Security Analyst (CEHv13 Module 02 Footprinting Review)\n"
        f"Target: {target}\n"
        f"Observed Metrics: NS={stats.get('ns_count', 0)}, MX={stats.get('mx_count', 0)}, "
        f"Emails={stats.get('harvested_emails', 0)}, Hosts={stats.get('harvested_hosts', 0)}, "
        f"Expiry={stats.get('expiry_date') or 'unknown'}\n"
        "Key Passive Observations:\n"
        f"{risk_block}\n"
        "Task: Summarize exposure priorities and recommend defensive hardening controls."
    )


def _rule_based_analysis(
    findings: Sequence[Finding | dict[str, Any]],
    target: str,
) -> dict[str, Any]:
    risk_items: list[dict[str, str]] = []
    countermeasures: list[dict[str, str]] = []
    stats: dict[str, Any] = {
        "ns_count": 0,
        "mx_count": 0,
        "harvested_emails": 0,
        "harvested_hosts": 0,
        "expiry_date": None,
        "errors": 0,
    }

    modules_seen: list[str] = []
    for raw_item in findings:
        item = _as_dict(raw_item)
        mod = str(item.get("module", ""))
        if mod and mod not in modules_seen:
            modules_seen.append(mod)
        if item.get("error"):
            stats["errors"] += 1

        data = item.get("data") or {}
        if not isinstance(data, dict):
            continue

        if mod == "dns_lookup":
            _extract_dns_insights(data, risk_items, countermeasures, stats)
        elif mod == "whois_lookup":
            _extract_whois_insights(data, risk_items, countermeasures, stats)
        elif mod == "harvester":
            _extract_harvester_insights(data, risk_items, countermeasures, stats)

    if not countermeasures:
        countermeasures.append(
            {
                "ceh_ref": "M02-Ch11-Automation",
                "action": "Maintain continuous passive footprinting baselines and verify SPF/DMARC/DNSSEC.",
            }
        )

    deduped_countermeasures = _dedupe_countermeasures(countermeasures)
    prompt_template = _build_prompt_template(target, stats, risk_items)

    executive_summary = (
        f"Passive reconnaissance for {target} evaluated {len(findings)} finding(s) across "
        f"{len(modules_seen)} module(s). Observed {stats['ns_count']} NS record(s), "
        f"{stats['mx_count']} MX record(s), {stats['harvested_emails']} exposed email(s), and "
        f"{stats['harvested_hosts']} enumerated host(s); identified {len(risk_items)} risk item(s) "
        f"and {len(deduped_countermeasures)} CEHv13 Module 02 countermeasure(s)."
    )

    return {
        "mode": "rule-based",
        "ceh_ref": "M02-Ch11-AI",
        "executive_summary": executive_summary,
        "risk_items": risk_items,
        "countermeasures": deduped_countermeasures,
        "ai_prompt_template": prompt_template,
    }


def _call_online_ai(
    endpoint: str,
    api_key: str,
    target: str,
    baseline: dict[str, Any],
) -> dict[str, Any]:
    parsed_url = urllib.parse.urlparse(endpoint)
    if parsed_url.scheme not in ("http", "https") or not parsed_url.netloc:
        raise ValueError(f"Invalid RECON_AI_ENDPOINT URL: {endpoint!r}")

    request_body = json.dumps(
        {
            "target": target,
            "prompt": baseline["ai_prompt_template"],
            "risk_items": baseline["risk_items"],
            "countermeasures": baseline["countermeasures"],
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        endpoint,
        data=request_body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
            "User-Agent": "recon-demo/0.1",
        },
    )

    with urllib.request.urlopen(req, timeout=AI_TIMEOUT_SECONDS) as resp:
        raw_bytes = resp.read(MAX_AI_RESPONSE_BYTES)
        response_data = json.loads(raw_bytes.decode("utf-8", errors="replace"))

    if not isinstance(response_data, dict):
        raise ValueError("Online AI endpoint did not return a JSON object.")

    summary = response_data.get("executive_summary")
    if not summary and isinstance(response_data.get("choices"), list) and response_data["choices"]:
        first = response_data["choices"][0]
        if isinstance(first, dict):
            msg = first.get("message") or {}
            if isinstance(msg, dict) and msg.get("content"):
                summary = str(msg["content"])

    return {
        "mode": "online",
        "ceh_ref": "M02-Ch11-AI",
        "executive_summary": str(summary or baseline["executive_summary"]),
        "risk_items": response_data.get("risk_items") or baseline["risk_items"],
        "countermeasures": response_data.get("countermeasures") or baseline["countermeasures"],
        "ai_prompt_template": baseline["ai_prompt_template"],
    }


def analyze_findings(
    findings: Sequence[Finding | dict[str, Any]],
    target: str,
    online: bool = False,
) -> dict[str, Any]:
    """Analyze reconnaissance findings in rule-based mode or optional online AI mode."""
    baseline = _rule_based_analysis(findings, target)
    if not online:
        return baseline

    endpoint = os.environ.get("RECON_AI_ENDPOINT", "").strip()
    api_key = os.environ.get("RECON_AI_API_KEY", "").strip()
    if not endpoint or not api_key:
        reason = "missing RECON_AI_ENDPOINT or RECON_AI_API_KEY"
        baseline["mode"] = f"rule-based (fallback: {reason})"
        baseline["note"] = f"Online AI mode requested but {reason}; used rule-based analyzer."
        return baseline

    try:
        return _call_online_ai(endpoint, api_key, target, baseline)
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        baseline["mode"] = f"rule-based (fallback: {exc})"
        baseline["note"] = f"Online AI request failed ({exc}); fell back to rule-based analyzer."
        return baseline
