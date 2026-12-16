# Social Engineering Tabletop Plan: example.com

## 1. Purpose and Tabletop Scope
- Target organization domain: `example.com`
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
- [ ] Security team monitors lookalike domain registrations for `example.com`.
- [ ] Mail gateways enforce `DMARC p=reject` and flag external sender banners.
- [ ] Phishing-resistant MFA (FIDO2/WebAuthn) is enforced for privileged accounts.

## 5. Strictly Prohibited Actions
- Crafting or sending live phishing emails, lure templates, or credential-harvesting pages.
- Calling employees using deceptive pretexts outside an approved executive tabletop.
- Collecting, storing, or testing real user passwords or session cookies.
