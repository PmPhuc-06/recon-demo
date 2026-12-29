"""CLI entry point for recon-demo."""

from __future__ import annotations

import argparse
import os
import shutil
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from recon_demo import orchestrator
from recon_demo.active import dns_active, email_header, port_scan, traceroute
from recon_demo.awareness import se_plan
from recon_demo.core.logger import get_logger
from recon_demo.core.scope_guard import ScopeGuard
from recon_demo.passive import (
    archive_org,
    dns_lookup,
    dork,
    harvester,
    ip_geolocation,
    reverse_dns,
    whois_lookup,
)
from recon_demo.reporting import html_report, json_report, markdown_report


def _shared_output_parser() -> argparse.ArgumentParser:
    parent = argparse.ArgumentParser(add_help=False)
    parent.add_argument(
        "--out",
        default=argparse.SUPPRESS,
        help="Write serialized report output to file path.",
    )
    parent.add_argument(
        "--format",
        choices=("json", "md", "html"),
        default=argparse.SUPPRESS,
        help="Output format (json, md, html).",
    )
    return parent


def _resolve_target(args: argparse.Namespace, primary_attr: str) -> str:
    primary = getattr(args, primary_attr, None)
    fallback = getattr(args, "target", None)
    chosen = primary or fallback
    if not chosen:
        raise ValueError(f"Missing required --{primary_attr} or --target argument.")
    return str(chosen)


def _check_doctor_items() -> tuple[list[tuple[str, str, str]], bool]:
    rows: list[tuple[str, str, str]] = []

    for tool_name in ("dig", "whois", "nslookup"):
        found = shutil.which(tool_name)
        rows.append((tool_name, "OK" if found else "MISSING", found or "optional for offline mode"))

    trace_path = shutil.which("traceroute") or shutil.which("tracert")
    rows.append(
        ("traceroute/tracert", "OK" if trace_path else "MISSING", trace_path or "optional for offline mode")
    )

    harv_path = shutil.which("theHarvester") or shutil.which("theharvester")
    rows.append(
        ("theHarvester", "OK" if harv_path else "MISSING", harv_path or "optional for offline mode")
    )

    auth_set = bool(os.environ.get("RECON_AUTH_TOKEN", "").strip())
    rows.append(
        (
            "RECON_AUTH_TOKEN",
            "OK" if auth_set else "MISSING",
            "configured" if auth_set else "required only for active lab mode",
        )
    )

    scopes_ok = False
    scopes_detail = ""
    try:
        guard = ScopeGuard()
        scopes_ok = True
        scopes_detail = (
            f"passive={len(guard.config.passive_domains)} domain(s), "
            f"active={len(guard.config.active_cidrs)} CIDR(s)"
        )
    except Exception as exc:
        scopes_detail = str(exc)
    rows.append(("scopes.yaml", "OK" if scopes_ok else "MISSING", scopes_detail))

    samples_dir = Path(__file__).resolve().parents[2] / "samples"
    if not samples_dir.is_dir():
        samples_dir = Path.cwd() / "samples"
    samples_ok = all(
        (samples_dir / name).is_file()
        for name in (
            "sample_whois.txt",
            "sample_dns.json",
            "sample_geoip.json",
            "sample_harvester.json",
            "sample_rdns.json",
        )
    )
    rows.append(
        (
            "samples/*",
            "OK" if samples_ok else "MISSING",
            str(samples_dir) if samples_ok else "offline sample fixtures missing",
        )
    )

    offline_ready = scopes_ok and samples_ok
    return rows, offline_ready


def _run_doctor() -> int:
    rows, offline_ready = _check_doctor_items()
    print(f"{'Check':<22} {'Status':<8} Detail")
    print(f"{'-' * 22} {'-' * 8} {'-' * 40}")
    for name, status, detail in rows:
        print(f"{name:<22} {status:<8} {detail}")
    return 0 if offline_ready else 1


def _print_stdout(text: str) -> None:
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        text.encode(encoding)
    except (LookupError, UnicodeEncodeError):
        reconfigure = getattr(sys.stdout, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (AttributeError, OSError, ValueError):
                pass
    print(text)


def _emit_output(payload: Any, fmt: str, out_path: str | None) -> None:
    formatters = {
        "json": json_report,
        "md": markdown_report,
        "html": html_report,
    }
    formatter = formatters.get(fmt)
    if formatter is None:
        raise ValueError(f"Unsupported format {fmt!r}; expected json, md, or html.")
    if out_path:
        written = formatter.write(payload, out_path)
        print(f"Report written to {written}")
    else:
        _print_stdout(formatter.render(payload))


def _handle_passive(args: argparse.Namespace) -> dict[str, Any]:
    tool = args.passive_cmd
    if tool == "whois":
        domain = _resolve_target(args, "domain")
        return whois_lookup.lookup(domain, offline=args.offline)
    if tool == "dns":
        domain = _resolve_target(args, "domain")
        if args.all:
            return dns_lookup.lookup_many(domain, offline=args.offline)
        return dns_lookup.lookup(domain, record=args.record, offline=args.offline)
    if tool == "rdns":
        ip_addr = _resolve_target(args, "ip")
        checked_ip = ScopeGuard().require_passive_ip(ip_addr)
        return reverse_dns.reverse(checked_ip, offline=args.offline)
    if tool == "geoip":
        ip_addr = _resolve_target(args, "ip")
        checked_ip = ScopeGuard().require_passive_ip(ip_addr)
        return ip_geolocation.lookup(checked_ip, online=args.online)
    if tool == "archive":
        domain = _resolve_target(args, "domain")
        return archive_org.build_urls(domain)
    if tool == "harvest":
        domain = _resolve_target(args, "domain")
        return harvester.harvest(
            domain,
            source=args.source,
            limit=args.limit,
            offline=args.offline,
        )
    if tool == "dork":
        domain = _resolve_target(args, "domain")
        if args.part:
            parts: list[tuple[str, str]] = [("site", domain)]
            for raw_part in args.part:
                op, sep, val = raw_part.partition("=")
                if not sep:
                    raise ValueError(f"Invalid --part {raw_part!r}; expected op=value.")
                parts.append((op, val))
            return dork.describe_dork(parts)
        return dork.generate_dorks(domain)
    raise ValueError(f"Unknown passive subcommand: {tool}")


def _resolve_auth_token(args: argparse.Namespace) -> str | None:
    if getattr(args, "token", None) is not None:
        return str(args.token)
    return os.environ.get("RECON_AUTH_TOKEN")


def _handle_active(args: argparse.Namespace) -> dict[str, Any]:
    tool = args.active_cmd
    token = _resolve_auth_token(args)
    if tool == "dns":
        return dns_active.query_lab_dns(
            args.domain,
            record_type=args.record_type,
            server=args.server,
            authorized=args.authorized,
            token=token,
        )
    if tool == "traceroute":
        return traceroute.run(
            args.target,
            authorized=args.authorized,
            token=token,
        )
    if tool == "portscan":
        return port_scan.scan(
            args.target,
            args.ports,
            authorized=args.authorized,
            token=token,
        )
    raise ValueError(f"Unknown active subcommand: {tool}")


def _handle_awareness(args: argparse.Namespace) -> dict[str, Any]:
    if args.awareness_cmd == "plan":
        return se_plan.generate(args.target, output_dir=args.out_dir)
    raise ValueError(f"Unknown awareness subcommand: {args.awareness_cmd}")


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argument parser."""
    shared = _shared_output_parser()
    parser = argparse.ArgumentParser(
        prog="recon-demo",
        description="Educational CEHv13 Module 02 reconnaissance CLI.",
        parents=[shared],
    )
    parser.add_argument("--version", action="version", version="recon-demo 0.1.0")

    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    subparsers.add_parser(
        "doctor",
        help="Verify external tools, environment variables, and scope configuration.",
        parents=[shared],
    )

    passive_parser = subparsers.add_parser(
        "passive",
        help="Run a single passive reconnaissance module.",
        parents=[shared],
    )
    passive_sub = passive_parser.add_subparsers(
        dest="passive_cmd",
        required=True,
        metavar="MODULE",
    )

    p_dork = passive_sub.add_parser("dork", help="Build validated Google dorks.", parents=[shared])
    p_dork.add_argument("--domain", help="Passive-scoped domain.")
    p_dork.add_argument("--target", help="Target domain.")
    p_dork.add_argument(
        "--part",
        action="append",
        help="Additional dork term formatted as operator=value (repeatable).",
    )

    p_whois = passive_sub.add_parser("whois", help="Run WHOIS lookup.", parents=[shared])
    p_whois.add_argument("--domain", help="Passive-scoped domain.")
    p_whois.add_argument("--target", help="Target domain.")
    p_whois.add_argument("--offline", action="store_true", help="Use offline sample data.")

    p_dns = passive_sub.add_parser("dns", help="Run DNS record lookup.", parents=[shared])
    p_dns.add_argument("--domain", help="Passive-scoped domain.")
    p_dns.add_argument("--target", help="Target domain.")
    p_dns.add_argument("--record", default="A", help="DNS record type (default: A).")
    p_dns.add_argument("--all", action="store_true", help="Query default DNS record suite + DMARC.")
    p_dns.add_argument("--offline", action="store_true", help="Use offline sample data.")

    p_rdns = passive_sub.add_parser("rdns", help="Run reverse DNS PTR lookup.", parents=[shared])
    p_rdns.add_argument("--ip", help="IPv4/IPv6 address.")
    p_rdns.add_argument("--target", help="Target IP address.")
    p_rdns.add_argument("--offline", action="store_true", help="Use offline sample data.")

    p_geoip = passive_sub.add_parser("geoip", help="Run IP geolocation lookup.", parents=[shared])
    p_geoip.add_argument("--ip", help="IPv4/IPv6 address.")
    p_geoip.add_argument("--target", help="Target IP address.")
    p_geoip.add_argument(
        "--online",
        action="store_true",
        help="Query RECON_GEOIP_URL instead of offline sample.",
    )

    p_archive = passive_sub.add_parser(
        "archive",
        help="Build Archive.org Wayback URLs.",
        parents=[shared],
    )
    p_archive.add_argument("--domain", help="Passive-scoped domain.")
    p_archive.add_argument("--target", help="Target domain.")

    p_harvest = passive_sub.add_parser(
        "harvest",
        help="Run theHarvester passive OSINT wrapper.",
        parents=[shared],
    )
    p_harvest.add_argument("--domain", help="Passive-scoped domain.")
    p_harvest.add_argument("--target", help="Target domain.")
    p_harvest.add_argument("--source", default="crtsh", help="Public source (default: crtsh).")
    p_harvest.add_argument("--limit", type=int, default=50, help="Result limit <= 200 (default: 50).")
    p_harvest.add_argument("--offline", action="store_true", help="Use offline sample data.")

    p_pipe = subparsers.add_parser(
        "pipeline",
        help="Run the full passive reconnaissance pipeline.",
        parents=[shared],
    )
    p_pipe.add_argument("--domain", required=True, help="Passive-scoped domain.")
    p_pipe.add_argument("--offline", action="store_true", help="Run pipeline using offline samples.")
    p_pipe.add_argument("--source", default="crtsh", help="theHarvester public source (default: crtsh).")
    p_pipe.add_argument("--limit", type=int, default=50, help="theHarvester limit <= 200 (default: 50).")
    p_pipe.add_argument("--ai-online", action="store_true", help="Enable online AI analysis if configured.")

    active_parser = subparsers.add_parser(
        "active",
        help="Run authorized lab-only active reconnaissance modules.",
        parents=[shared],
    )
    active_sub = active_parser.add_subparsers(
        dest="active_cmd",
        required=True,
        metavar="MODULE",
    )

    a_dns = active_sub.add_parser("dns", help="Query lab DNS records.", parents=[shared])
    a_dns.add_argument("--domain", required=True, help="Active lab-scoped domain.")
    a_dns.add_argument("--type", dest="record_type", default="A", help="DNS record type (default: A).")
    a_dns.add_argument("--server", help="Optional lab DNS server IP/hostname.")
    a_dns.add_argument("--authorized", action="store_true", help="Confirm lab authorization.")
    a_dns.add_argument("--token", help="Authorization token matching RECON_AUTH_TOKEN.")

    a_trace = active_sub.add_parser("traceroute", help="Run lab traceroute/tracert.", parents=[shared])
    a_trace.add_argument("--target", required=True, help="Active lab-scoped IP or domain.")
    a_trace.add_argument("--authorized", action="store_true", help="Confirm lab authorization.")
    a_trace.add_argument("--token", help="Authorization token matching RECON_AUTH_TOKEN.")

    a_scan = active_sub.add_parser("portscan", help="Run bounded lab TCP port scan.", parents=[shared])
    a_scan.add_argument("--target", required=True, help="Active lab-scoped IP or domain.")
    a_scan.add_argument("--ports", default="22,80,443", help="Ports or ranges (default: 22,80,443).")
    a_scan.add_argument("--authorized", action="store_true", help="Confirm lab authorization.")
    a_scan.add_argument("--token", help="Authorization token matching RECON_AUTH_TOKEN.")

    p_email = subparsers.add_parser(
        "email-header",
        help="Inspect an offline .eml file for header and auth anomalies.",
        parents=[shared],
    )
    p_email.add_argument("--file", required=True, help="Path to .eml file inside CWD or samples/.")

    awareness_parser = subparsers.add_parser(
        "awareness",
        help="Generate awareness-only defensive plans.",
        parents=[shared],
    )
    awareness_sub = awareness_parser.add_subparsers(
        dest="awareness_cmd",
        required=True,
        metavar="ACTION",
    )
    aw_plan = awareness_sub.add_parser("plan", help="Generate tabletop and awareness plans.", parents=[shared])
    aw_plan.add_argument("--target", required=True, help="Passive-scoped target domain.")
    aw_plan.add_argument("--out-dir", default="reports/awareness", help="Directory for generated markdown plans.")

    p_report = subparsers.add_parser(
        "report",
        help="Convert a saved JSON report into html, md, or json format.",
        parents=[shared],
    )
    p_report.add_argument("--input", required=True, help="Input JSON report path.")

    return parser


def _cli_target_label(args: argparse.Namespace) -> str:
    for attr in ("domain", "target", "ip", "file", "input"):
        val = getattr(args, attr, None)
        if val:
            return str(val)
    return "-"


def _cli_module_label(args: argparse.Namespace) -> str:
    if args.command == "passive":
        return f"passive.{args.passive_cmd}"
    if args.command == "active":
        return f"active.{args.active_cmd}"
    if args.command == "awareness":
        return f"awareness.{args.awareness_cmd}"
    return str(args.command)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the recon-demo CLI and return exit code 0, 1, or 2."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return 0

    logger = get_logger("recon_demo.cli")
    module_label = _cli_module_label(args)
    target_label = _cli_target_label(args)
    fmt = getattr(args, "format", "json")
    out_path = getattr(args, "out", None)

    try:
        if args.command == "doctor":
            rc = _run_doctor()
            logger.info("module=%s target=%s status=%s", module_label, target_label, "ok" if rc == 0 else "error")
            return rc
        if args.command == "passive":
            result = _handle_passive(args)
            _emit_output(result, fmt, out_path)
            logger.info("module=%s target=%s status=%s", module_label, target_label, "error" if result.get("error") else "ok")
            return 0
        if args.command == "pipeline":
            opts = orchestrator.PipelineOptions(
                offline=args.offline,
                source=args.source,
                limit=args.limit,
                ai_online=args.ai_online,
            )
            report = orchestrator.run_pipeline(args.domain, opts)
            _emit_output(report, fmt, out_path)
            logger.info("module=%s target=%s status=ok", module_label, target_label)
            return 0
        if args.command == "active":
            result = _handle_active(args)
            _emit_output(result, fmt, out_path)
            logger.info("module=%s target=%s status=%s", module_label, target_label, "error" if result.get("error") else "ok")
            return 0
        if args.command == "email-header":
            result = email_header.analyze_eml(args.file)
            _emit_output(result, fmt, out_path)
            logger.info("module=%s target=%s status=ok", module_label, target_label)
            return 0
        if args.command == "awareness":
            result = _handle_awareness(args)
            _emit_output(result, fmt, out_path)
            logger.info("module=%s target=%s status=ok", module_label, target_label)
            return 0
        if args.command == "report":
            loaded = json_report.load_report_data(args.input)
            _emit_output(loaded, fmt, out_path)
            logger.info("module=%s target=%s status=ok", module_label, target_label)
            return 0
    except PermissionError as exc:
        logger.info("module=%s target=%s status=denied", module_label, target_label)
        print(f"Scope or authorization denied: {exc}", file=sys.stderr)
        return 2
    except (ValueError, KeyError, TypeError, FileNotFoundError, OSError) as exc:
        logger.info("module=%s target=%s status=error", module_label, target_label)
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    parser.print_help()
    return 1
