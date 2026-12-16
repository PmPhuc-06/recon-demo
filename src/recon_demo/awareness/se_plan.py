"""Awareness-only social engineering tabletop and defense plan generator."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from recon_demo.core.scope_guard import ScopeGuard


def generate(
    target: str,
    output_dir: str | Path = "reports/awareness",
    config_path: str | Path | None = None,
) -> dict[str, Any]:
    """Generate awareness-only simulation_plan.md and awareness_report.md for a scoped target."""
    validated_target = ScopeGuard(config_path).require_passive(target)
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    sim_path = out_dir / "simulation_plan.md"
    report_path = out_dir / "awareness_report.md"

    sim_content = f"""# Social Engineering Tabletop Plan: {validated_target}

## 1. Purpose and Tabletop Scope
- Target organization domain: `{validated_target}`
- Format: Guided tabletop discussion (no live phishing delivery, no credential capture, no deceptive payload).
- Reference: CEHv13 Module 02 - Social Engineering Awareness & Countermeasures.

## 2. Indicators of Phishing and Pretexting
- Sender address mismatch (`From` vs `Return-Path` or `Reply-To`).
- Failed or missing `SPF`, `DKIM`, and `DMARC` authentication headers.
- Lookalike domains (typosquatting, homoglyphs, unexpected subdomains).
- Artificial urgency, authority pressure, or requests to bypass verification channels.
- Unsolicited requests for MFA codes, session tokens, or password resets.

## 3. Incident Reporting Procedure
1. Do not forward suspicious attachments or click embedded links.
2. Preserve the raw `.eml` message and inspect headers via offline tooling (`recon-demo email-header --file <path>`).
3. Report immediately to the SOC / IT Security channel with timestamp and message ID.
4. If credentials or MFA prompts were interacted with, revoke active sessions and rotate credentials immediately.

## 4. Awareness Verification Checklist
- [ ] Employees verify financial or privilege-change requests via an out-of-band phone/directory contact.
- [ ] Security team monitors lookalike domain registrations for `{validated_target}`.
- [ ] Mail gateways enforce `DMARC p=reject` and flag external sender banners.
- [ ] Phishing-resistant MFA (FIDO2/WebAuthn) is enforced for privileged accounts.

## 5. Strictly Prohibited Actions
- Crafting or sending live phishing emails, lure templates, or credential-harvesting pages.
- Calling employees using deceptive pretexts outside an approved executive tabletop.
- Collecting, storing, or testing real user passwords or session cookies.
"""

    report_content = f"""# Security Awareness Assessment Report: {validated_target}

## 1. Executive Posture Summary
- Target domain: `{validated_target}`
- Assessment mode: Awareness-only defensive review (no live social engineering execution).
- Objective: Reduce susceptibility to pretexting, domain spoofing, and email-borne social engineering.

## 2. Core Defensive Controls
- **Email Authentication**: Enforce SPF (`-all`), DKIM signing, and DMARC (`p=reject`) on `{validated_target}`.
- **Identity Hardening**: Require FIDO2/WebAuthn MFA and block legacy authentication protocols.
- **Verification Culture**: Require secondary callback confirmation for payment, access, or DNS changes.

## 3. Awareness Training Checklist
- [ ] Annual role-based phishing and pretexting tabletop exercises completed.
- [ ] Clear one-click reporting workflow communicated to all staff.
- [ ] Quarterly review of public OSINT exposure (email addresses, org charts, DNS TXT tokens).

## 4. Prohibited Scope Reminder
- This module generates defensive planning artifacts only and contains no phishing lure templates.
"""

    sim_path.write_text(sim_content, encoding="utf-8")
    report_path.write_text(report_content, encoding="utf-8")

    return {
        "module": "se_plan",
        "target": validated_target,
        "passive": True,
        "available": True,
        "source": "awareness-only plan",
        "ceh_ref": "M02-Ch10-Awareness",
        "output_dir": str(out_dir),
        "files": [str(sim_path), str(report_path)],
        "error": None,
    }
