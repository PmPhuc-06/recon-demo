"""Scope enforcement and authorization guard for passive and active modules."""

from __future__ import annotations

import hmac
import ipaddress
import os
import socket
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from recon_demo.core.validators import is_valid_hostname

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def _default_config_path() -> Path:
    repo_candidate = Path(__file__).resolve().parents[3] / "config" / "scopes.yaml"
    if repo_candidate.is_file():
        return repo_candidate
    return Path.cwd() / "config" / "scopes.yaml"


@dataclass(frozen=True)
class ScopeConfig:
    """Parsed configuration from scopes.yaml."""

    passive_domains: tuple[str, ...]
    active_domains: tuple[str, ...]
    active_cidrs: tuple[IPNetwork, ...]
    active_max_ports: int
    requests_per_minute: int
    report_default_format: str
    report_output_dir: str
    passive_cidrs: tuple[IPNetwork, ...] = ()

    @classmethod
    def from_file(cls, path: str | Path | None = None) -> ScopeConfig:
        """Load and parse a YAML scope configuration file."""
        config_path = Path(path) if path is not None else _default_config_path()
        if not config_path.is_file():
            raise FileNotFoundError(f"Scope config file not found: {config_path}")

        raw: Any = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
        if not isinstance(raw, dict):
            raise ValueError(f"Invalid scope config structure in {config_path}")

        passive_cfg = raw.get("passive") or {}
        active_cfg = raw.get("active") or {}
        rate_cfg = raw.get("rate_limit") or {}
        report_cfg = raw.get("report") or {}

        passive_domains = tuple(
            str(d).strip().lower() for d in (passive_cfg.get("allowed_domains") or [])
        )
        passive_cidrs = tuple(
            ipaddress.ip_network(str(cidr).strip(), strict=False)
            for cidr in (passive_cfg.get("allowed_cidrs") or [])
        )
        active_domains = tuple(
            str(d).strip().lower() for d in (active_cfg.get("allowed_domains") or [])
        )
        active_cidrs = tuple(
            ipaddress.ip_network(str(cidr).strip(), strict=False)
            for cidr in (active_cfg.get("allowed_cidrs") or [])
        )

        return cls(
            passive_domains=passive_domains,
            active_domains=active_domains,
            active_cidrs=active_cidrs,
            active_max_ports=int(active_cfg.get("max_ports", 20)),
            requests_per_minute=int(rate_cfg.get("requests_per_minute", 10)),
            report_default_format=str(report_cfg.get("default_format", "md")),
            report_output_dir=str(report_cfg.get("output_dir", "reports/")),
            passive_cidrs=passive_cidrs,
        )


def _domain_matches(hostname: str, allowed_domains: tuple[str, ...]) -> bool:
    return any(
        hostname == domain or hostname.endswith(f".{domain}")
        for domain in allowed_domains
    )


def _ip_in_cidrs(ip_obj: IPAddress, allowed_cidrs: tuple[IPNetwork, ...]) -> bool:
    return any(ip_obj in network for network in allowed_cidrs)


def _resolve_all_ips(hostname: str) -> list[str]:
    try:
        addr_infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror as exc:
        raise PermissionError(
            f"Could not resolve active target {hostname!r} to verify lab CIDR: {exc}"
        ) from exc

    ips: list[str] = []
    seen: set[str] = set()
    for family, _, _, _, sockaddr in addr_infos:
        if family not in (socket.AF_INET, socket.AF_INET6):
            continue
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        if raw_ip not in seen:
            seen.add(raw_ip)
            ips.append(raw_ip)

    if not ips:
        raise PermissionError(
            f"DNS resolution for {hostname!r} returned no A/AAAA addresses."
        )
    return ips


class ScopeGuard:
    """Enforces passive domain boundaries and active lab authorization checks."""

    def __init__(self, config_path: str | Path | None = None) -> None:
        self.config = ScopeConfig.from_file(config_path)

    def require_passive(self, target: str) -> str:
        """Verify target is a valid hostname within passive.allowed_domains."""
        if not isinstance(target, str):
            raise ValueError("Target must be a string.")
        cleaned = target.strip().lower()
        if not is_valid_hostname(cleaned):
            raise ValueError(f"Invalid target hostname: {target!r}")
        if not _domain_matches(cleaned, self.config.passive_domains):
            raise PermissionError(
                f"Target {cleaned!r} is outside passive allowed_domains."
            )
        return cleaned

    def require_passive_ip(self, ip: str) -> str:
        """Verify ip is a valid IPv4/IPv6 address within passive.allowed_cidrs."""
        if not isinstance(ip, str) or not ip.strip():
            raise ValueError("IP address must be a non-empty string.")
        ip_obj = ipaddress.ip_address(ip.strip())
        if not _ip_in_cidrs(ip_obj, self.config.passive_cidrs):
            raise PermissionError(
                f"Target IP {ip_obj} is outside passive allowed_cidrs."
            )
        return str(ip_obj)

    def require_active(
        self,
        target: str,
        authorized: bool,
        token: str | None = None,
    ) -> str:
        """Verify authorization flag, RECON_AUTH_TOKEN, and active lab scope; return verified IP."""
        if not authorized:
            raise PermissionError("Active recon requires --authorized flag.")

        expected_token = os.environ.get("RECON_AUTH_TOKEN", "")
        if not expected_token:
            raise PermissionError(
                "RECON_AUTH_TOKEN environment variable is not set or empty."
            )
        if not token or not hmac.compare_digest(
            token.encode("utf-8"), expected_token.encode("utf-8")
        ):
            raise PermissionError("Invalid authorization token for active recon.")

        if not isinstance(target, str) or not target.strip():
            raise ValueError("Active target must be a non-empty string.")
        cleaned = target.strip().lower()

        try:
            ip_obj = ipaddress.ip_address(cleaned)
        except ValueError:
            ip_obj = None

        if ip_obj is not None:
            if not _ip_in_cidrs(ip_obj, self.config.active_cidrs):
                raise PermissionError(
                    f"Target IP {ip_obj} is outside active allowed_cidrs."
                )
            return str(ip_obj)

        if not is_valid_hostname(cleaned):
            raise ValueError(f"Invalid active target hostname or IP: {target!r}")
        if not _domain_matches(cleaned, self.config.active_domains):
            raise PermissionError(
                f"Target {cleaned!r} is outside active allowed_domains."
            )

        resolved_ips = _resolve_all_ips(cleaned)
        for ip_str in resolved_ips:
            resolved_ip = ipaddress.ip_address(ip_str)
            if not _ip_in_cidrs(resolved_ip, self.config.active_cidrs):
                raise PermissionError(
                    f"Resolved IP {ip_str} for {cleaned!r} is outside active allowed_cidrs."
                )

        return resolved_ips[0]


def require_passive(target: str, config_path: str | Path | None = None) -> str:
    """Validate passive target against configured scope."""
    return ScopeGuard(config_path).require_passive(target)


def require_passive_ip(ip: str, config_path: str | Path | None = None) -> str:
    """Validate passive IP target against configured passive.allowed_cidrs."""
    return ScopeGuard(config_path).require_passive_ip(ip)


def require_active(
    target: str,
    authorized: bool,
    token: str | None = None,
    config_path: str | Path | None = None,
) -> str:
    """Validate active authorization, token, and target scope; return verified IP."""
    return ScopeGuard(config_path).require_active(target, authorized, token)
