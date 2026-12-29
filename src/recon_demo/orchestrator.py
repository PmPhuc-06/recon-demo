"""Passive reconnaissance pipeline orchestration (CEHv13 Module 02)."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from recon_demo import ai_analyzer
from recon_demo.core.evidence import save_evidence
from recon_demo.core.logger import get_logger
from recon_demo.core.rate_limiter import RateLimiter
from recon_demo.core.scope_guard import ScopeGuard
from recon_demo.models import Category, Finding, ReconReport, utc_now_iso
from recon_demo.passive import (
    archive_org,
    dns_lookup,
    dork,
    harvester,
    ip_geolocation,
    reverse_dns,
    whois_lookup,
)

MAX_COLLECTED_IPS = 20


@dataclass
class PipelineOptions:
    """Configuration options for a passive reconnaissance pipeline run."""

    offline: bool = False
    source: str = "crtsh"
    limit: int = 50
    ai_online: bool = False
    config_path: str | Path | None = None
    save_evidence: bool = True
    evidence_dir: str | Path = "reports/evidence"


def _coerce_options(options: PipelineOptions | dict[str, Any] | None) -> PipelineOptions:
    if options is None:
        return PipelineOptions()
    if isinstance(options, PipelineOptions):
        return options
    return PipelineOptions(
        offline=bool(options.get("offline", False)),
        source=str(options.get("source", "crtsh")),
        limit=int(options.get("limit", 50)),
        ai_online=bool(options.get("ai_online", False)),
        config_path=options.get("config_path"),
        save_evidence=bool(options.get("save_evidence", True)),
        evidence_dir=options.get("evidence_dir", "reports/evidence"),
    )


def _persist_evidence(
    opts: PipelineOptions,
    module: str,
    target: str,
    payload: dict[str, Any],
) -> str | None:
    if not opts.save_evidence:
        return None
    serialized = json.dumps(payload, indent=2, ensure_ascii=False, default=str)
    return save_evidence(module, target, serialized, evidence_dir=opts.evidence_dir)


def _collect_unique_ips(
    dns_data: dict[str, Any] | None,
    harvester_data: dict[str, Any] | None,
    limit: int = MAX_COLLECTED_IPS,
) -> list[str]:
    ips: list[str] = []

    def _add_ip(raw_val: str) -> None:
        if len(ips) >= limit:
            return
        candidate = raw_val.strip()
        try:
            normalized = str(ipaddress.ip_address(candidate))
        except ValueError:
            return
        if normalized not in ips:
            ips.append(normalized)

    if isinstance(dns_data, dict):
        records = dns_data.get("records") or {}
        for rec_type in ("A", "AAAA"):
            entry = records.get(rec_type) or {}
            if entry.get("available"):
                for val in entry.get("records") or []:
                    _add_ip(str(val))

    if isinstance(harvester_data, dict):
        inner = harvester_data.get("data") or {}
        if isinstance(inner, dict):
            for val in inner.get("ips") or []:
                _add_ip(str(val))

    return ips


def _build_finding(
    *,
    module: str,
    category: Category,
    target: str,
    source: str,
    data: dict[str, Any],
    ceh_ref: str,
    opts: PipelineOptions,
    logger: Any | None = None,
    error: str | None = None,
) -> Finding:
    ev_path = _persist_evidence(opts, module, target, data if data else {"error": error})
    if logger is not None:
        status = "error" if error else "ok"
        logger.info("module=%s target=%s status=%s", module, target, status)
    return Finding(
        module=module,
        category=category,
        target=target,
        source=source,
        passive=True,
        data=data,
        timestamp=utc_now_iso(),
        evidence_path=ev_path,
        ceh_ref=ceh_ref,
        error=error,
    )


def run_pipeline(
    domain: str,
    options: PipelineOptions | dict[str, Any] | None = None,
) -> ReconReport:
    """Execute the passive reconnaissance pipeline for a scoped domain."""
    opts = _coerce_options(options)
    opts.source = harvester.validate_source(opts.source)
    opts.limit = harvester.validate_limit(opts.limit)
    guard = ScopeGuard(opts.config_path)
    target = guard.require_passive(domain)

    logger = get_logger("recon_demo.orchestrator")
    limiter = RateLimiter(guard.config.requests_per_minute)
    started_at = utc_now_iso()
    findings: list[Finding] = []
    risk_notes: list[str] = []

    dns_result: dict[str, Any] | None = None
    harvester_result: dict[str, Any] | None = None

    try:
        dns_result = dns_lookup.lookup_many(
            target,
            offline=opts.offline,
            config_path=opts.config_path,
            rate_limiter=limiter,
        )
        dns_err = "; ".join(f"{k}: {v}" for k, v in (dns_result.get("errors") or {}).items()) or None
        findings.append(
            _build_finding(
                module="dns_lookup",
                category="network",
                target=target,
                source=str(dns_result.get("source", "dns")),
                data=dns_result,
                ceh_ref="M02-Ch07-DNS",
                opts=opts,
                logger=logger,
                error=dns_err,
            )
        )
        for obs in dns_result.get("observations") or []:
            risk_notes.append(f"[DNS] {obs}")
    except Exception as exc:
        logger.warning("dns_lookup failed for %s: %s", target, exc)
        findings.append(
            _build_finding(
                module="dns_lookup",
                category="network",
                target=target,
                source="error",
                data={},
                ceh_ref="M02-Ch07-DNS",
                opts=opts,
                error=str(exc),
            )
        )

    try:
        if not opts.offline:
            limiter.acquire()
        whois_result = whois_lookup.lookup(
            target,
            offline=opts.offline,
            config_path=opts.config_path,
        )
        findings.append(
            _build_finding(
                module="whois_lookup",
                category="organization",
                target=target,
                source=str(whois_result.get("source", "whois")),
                data=whois_result,
                ceh_ref="M02-Ch07-WHOIS",
                opts=opts,
                logger=logger,
                error=whois_result.get("error"),
            )
        )
    except Exception as exc:
        logger.warning("whois_lookup failed for %s: %s", target, exc)
        findings.append(
            _build_finding(
                module="whois_lookup",
                category="organization",
                target=target,
                source="error",
                data={},
                ceh_ref="M02-Ch07-WHOIS",
                opts=opts,
                error=str(exc),
            )
        )

    try:
        if not opts.offline:
            limiter.acquire()
        harvester_result = harvester.harvest(
            target,
            source=opts.source,
            limit=opts.limit,
            offline=opts.offline,
            config_path=opts.config_path,
        )
        findings.append(
            _build_finding(
                module="harvester",
                category="organization",
                target=target,
                source=str(harvester_result.get("source", "theHarvester")),
                data=harvester_result,
                ceh_ref="M02-Ch11-Automation",
                opts=opts,
                logger=logger,
                error=harvester_result.get("error"),
            )
        )
    except Exception as exc:
        logger.warning("harvester failed for %s: %s", target, exc)
        findings.append(
            _build_finding(
                module="harvester",
                category="organization",
                target=target,
                source="error",
                data={},
                ceh_ref="M02-Ch11-Automation",
                opts=opts,
                error=str(exc),
            )
        )

    collected_ips = _collect_unique_ips(dns_result, harvester_result, limit=MAX_COLLECTED_IPS)

    for ip_addr in collected_ips:
        try:
            if not opts.offline:
                limiter.acquire()
            rdns_result = reverse_dns.reverse(ip_addr, offline=opts.offline)
            findings.append(
                _build_finding(
                    module="reverse_dns",
                    category="network",
                    target=ip_addr,
                    source=str(rdns_result.get("source", "socket.gethostbyaddr")),
                    data=rdns_result,
                    ceh_ref="M02-Ch07-DNS",
                    opts=opts,
                    logger=logger,
                    error=rdns_result.get("error"),
                )
            )
        except Exception as exc:
            logger.warning("reverse_dns failed for %s: %s", ip_addr, exc)
            findings.append(
                _build_finding(
                    module="reverse_dns",
                    category="network",
                    target=ip_addr,
                    source="error",
                    data={},
                    ceh_ref="M02-Ch07-DNS",
                    opts=opts,
                    error=str(exc),
                )
            )

    for ip_addr in collected_ips:
        try:
            geo_result = ip_geolocation.lookup(ip_addr, online=False)
            findings.append(
                _build_finding(
                    module="ip_geolocation",
                    category="network",
                    target=ip_addr,
                    source=str(geo_result.get("source", "offline sample")),
                    data=geo_result,
                    ceh_ref="M02-Ch07-GeoIP",
                    opts=opts,
                    logger=logger,
                    error=geo_result.get("error"),
                )
            )
        except Exception as exc:
            logger.warning("ip_geolocation failed for %s: %s", ip_addr, exc)
            findings.append(
                _build_finding(
                    module="ip_geolocation",
                    category="network",
                    target=ip_addr,
                    source="error",
                    data={},
                    ceh_ref="M02-Ch07-GeoIP",
                    opts=opts,
                    error=str(exc),
                )
            )

    try:
        arch_result = archive_org.build_urls(target, config_path=opts.config_path)
        findings.append(
            _build_finding(
                module="archive_org",
                category="organization",
                target=target,
                source=str(arch_result.get("source", "url_builder")),
                data=arch_result,
                ceh_ref="M02-Ch04-Archive",
                opts=opts,
                logger=logger,
                error=arch_result.get("error"),
            )
        )
    except Exception as exc:
        logger.warning("archive_org failed for %s: %s", target, exc)
        findings.append(
            _build_finding(
                module="archive_org",
                category="organization",
                target=target,
                source="error",
                data={},
                ceh_ref="M02-Ch04-Archive",
                opts=opts,
                error=str(exc),
            )
        )

    try:
        dork_entries = [
            dork.describe_dork([("site", target), ("filetype", "pdf")], config_path=opts.config_path),
            dork.describe_dork([("site", target), ("inurl", "admin")], config_path=opts.config_path),
        ]
        dork_payload: dict[str, Any] = {
            "module": "dork",
            "target": target,
            "passive": True,
            "available": True,
            "source": "dork_builder",
            "queries": dork_entries,
        }
        findings.append(
            _build_finding(
                module="dork",
                category="organization",
                target=target,
                source="dork_builder",
                data=dork_payload,
                ceh_ref="M02-Ch03-GoogleHacking",
                opts=opts,
                logger=logger,
            )
        )
    except Exception as exc:
        logger.warning("dork failed for %s: %s", target, exc)
        findings.append(
            _build_finding(
                module="dork",
                category="organization",
                target=target,
                source="error",
                data={},
                ceh_ref="M02-Ch03-GoogleHacking",
                opts=opts,
                error=str(exc),
            )
        )

    ai_result: dict[str, Any] | None = None
    try:
        ai_result = ai_analyzer.analyze_findings(findings, target, online=opts.ai_online)
        for item in ai_result.get("risk_items") or []:
            risk_notes.append(
                f"[{str(item.get('severity', 'info')).upper()}] {item.get('title')}: {item.get('evidence')}"
            )
        logger.info("module=ai_analyzer target=%s status=ok", target)
    except Exception as exc:
        logger.warning("ai_analyzer failed for %s: %s", target, exc)
        ai_result = {
            "mode": "error",
            "ceh_ref": "M02-Ch11-AI",
            "error": str(exc),
        }

    harvester_inner = (harvester_result or {}).get("data") or {}
    category_counts: dict[str, int] = {"organization": 0, "network": 0, "system": 0}
    modules_with_errors: list[str] = []
    for finding in findings:
        category_counts[finding.category] = category_counts.get(finding.category, 0) + 1
        if finding.error:
            modules_with_errors.append(f"{finding.module}({finding.target})")

    summary: dict[str, Any] = {
        "offline": opts.offline,
        "total_findings": len(findings),
        "categories": category_counts,
        "ips_collected": collected_ips,
        "ips_count": len(collected_ips),
        "emails_count": len(harvester_inner.get("emails") or []),
        "hosts_count": len(harvester_inner.get("hosts") or []),
        "findings_with_errors": len(modules_with_errors),
        "error_sources": modules_with_errors,
    }

    report = ReconReport(
        target=target,
        scope="passive",
        findings=findings,
        started_at=started_at,
        finished_at=None,
        summary=summary,
        risk_notes=risk_notes,
        ai_analysis=ai_result,
    )
    report.finalize()
    logger.info(
        "module=pipeline target=%s status=ok findings=%d errors=%d",
        target,
        len(findings),
        len(modules_with_errors),
    )
    return report
