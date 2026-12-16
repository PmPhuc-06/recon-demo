"""Offline email header analyzer with path traversal protection."""

from __future__ import annotations

import email
import email.policy
from email.utils import parseaddr
from pathlib import Path
from typing import Any


def _default_allowed_roots() -> tuple[Path, ...]:
    cwd = Path.cwd().resolve()
    samples_dir = (Path(__file__).resolve().parents[3] / "samples").resolve()
    if samples_dir == cwd:
        return (cwd,)
    return (cwd, samples_dir)


def _resolve_safe_eml_path(
    file_path: str | Path,
    allowed_roots: tuple[Path, ...] | None = None,
) -> Path:
    if isinstance(file_path, str) and ("\x00" in file_path or not file_path.strip()):
        raise ValueError("Invalid email file path.")

    candidate = Path(file_path)
    resolved = candidate.resolve()
    roots = allowed_roots or _default_allowed_roots()

    if not any(resolved.is_relative_to(root) for root in roots):
        raise PermissionError(
            f"Path traversal blocked: {file_path!r} must be inside the current working directory or samples/."
        )
    if not resolved.is_file():
        raise FileNotFoundError(f"Email file not found: {resolved}")
    return resolved


def _extract_auth_mechanism(auth_text: str, mechanism: str) -> str:
    lower = auth_text.lower()
    token = f"{mechanism}="
    if token not in lower:
        return "missing"
    for status in ("pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"):
        if f"{token}{status}" in lower:
            return status
    return "present"


def analyze_eml(
    file_path: str | Path,
    allowed_roots: tuple[Path, ...] | None = None,
) -> dict[str, Any]:
    """Parse an offline .eml file and return extracted headers, Received chain, and anomaly flags."""
    safe_path = _resolve_safe_eml_path(file_path, allowed_roots=allowed_roots)
    raw_bytes = safe_path.read_bytes()
    msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)

    def _hdr(name: str) -> str | None:
        val = msg.get(name)
        return str(val) if val is not None else None

    from_hdr = _hdr("From")
    to_hdr = _hdr("To")
    subject_hdr = _hdr("Subject")
    date_hdr = _hdr("Date")
    message_id_hdr = _hdr("Message-ID")
    return_path_hdr = _hdr("Return-Path")
    reply_to_hdr = _hdr("Reply-To")

    received_chain = [str(item) for item in msg.get_all("Received", [])]
    auth_results = [str(item) for item in msg.get_all("Authentication-Results", [])]
    auth_joined = "\n".join(auth_results)

    spf_status = _extract_auth_mechanism(auth_joined, "spf")
    dkim_status = _extract_auth_mechanism(auth_joined, "dkim")
    dmarc_status = _extract_auth_mechanism(auth_joined, "dmarc")

    from_addr = parseaddr(from_hdr or "")[1].lower()
    return_path_addr = parseaddr(return_path_hdr or "")[1].lower()
    reply_to_addr = parseaddr(reply_to_hdr or "")[1].lower()

    flags: list[str] = []
    if from_addr and return_path_addr and from_addr != return_path_addr:
        flags.append(
            f"From ({from_addr}) differs from Return-Path ({return_path_addr})."
        )
    if from_addr and reply_to_addr and reply_to_addr != from_addr:
        flags.append(
            f"Reply-To ({reply_to_addr}) differs from From ({from_addr})."
        )
    if spf_status != "pass":
        flags.append(f"SPF check did not pass (status={spf_status}).")
    if dkim_status != "pass":
        flags.append(f"DKIM check did not pass (status={dkim_status}).")
    if dmarc_status != "pass":
        flags.append(f"DMARC check did not pass (status={dmarc_status}).")

    return {
        "module": "email_header",
        "category": "system",
        "target": str(safe_path),
        "passive": True,
        "requires_authorization": False,
        "available": True,
        "source": "offline eml",
        "ceh_ref": "M02-Ch09-EmailHeader",
        "headers": {
            "from": from_hdr,
            "to": to_hdr,
            "subject": subject_hdr,
            "date": date_hdr,
            "message_id": message_id_hdr,
            "return_path": return_path_hdr,
            "reply_to": reply_to_hdr,
        },
        "received_chain": received_chain,
        "authentication_results": auth_results,
        "auth_summary": {
            "spf": spf_status,
            "dkim": dkim_status,
            "dmarc": dmarc_status,
        },
        "flags": flags,
        "error": None,
    }
