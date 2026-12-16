# Báo cáo Reconnaissance: `D:\Learn\An ninh mang\Module_2\samples\sample_email.eml`

## Thông tin chung

- **Target:** `D:\Learn\An ninh mang\Module_2\samples\sample_email.eml`
- **Scope snapshot:** `passive`
- **Started at:** ``
- **Finished at:** ``
- **Generated at:** ``

### Danh sách module

| # | Module | Target | Nhãn | CEH Ref | Trạng thái |
|---|---|---|---|---|---|
| 1 | email_header | D:\Learn\An ninh mang\Module_2\samples\sample_email.eml | OFFLINE-SAMPLE | M02-Ch09-EmailHeader | OK |

## Tổng hợp

| Chỉ số | Giá trị |
|---|---|
| total_findings | 1 |

## Phân tích AI & Countermeasures

Không có dữ liệu phân tích AI.

## Ghi chú rủi ro

- Không có ghi chú rủi ro.

## Chi tiết phát hiện

### 1. `email_header` (OFFLINE-SAMPLE)

- **Category:** `system`
- **Target:** `D:\Learn\An ninh mang\Module_2\samples\sample_email.eml`
- **Source:** `offline eml`
- **CEH Ref:** `M02-Ch09-EmailHeader`
- **Timestamp:** ``
- **Evidence Path:** `-`

```json
{
  "module": "email_header",
  "category": "system",
  "target": "D:\\Learn\\An ninh mang\\Module_2\\samples\\sample_email.eml",
  "passive": true,
  "requires_authorization": false,
  "available": true,
  "source": "offline eml",
  "ceh_ref": "M02-Ch09-EmailHeader",
  "headers": {
    "from": "Example Security <security@example.com>",
    "to": "Security Analyst <analyst@example.com>",
    "subject": "[Sample] Password Reset Verification Log",
    "date": "Tue, 15 Dec 2026 10:14:54 +0000",
    "message_id": "<20261215101454.12345@example.com>",
    "return_path": "<bounce-alert@relay.example.com>",
    "reply_to": "Helpdesk Alias <helpdesk@example.com>"
  },
  "received_chain": [
    "from mx-edge.example.com (mx-edge.example.com [192.0.2.25])\tby internal-mail.example.com (Postfix) with ESMTP id 9A1B2C3D4E\tfor <analyst@example.com>; Tue, 15 Dec 2026 10:15:02 +0000 (UTC)",
    "from relay2.example.com (relay2.example.com [198.51.100.40])\tby mx-edge.example.com (Postfix) with ESMTPS id 7F8E9D0C1B\tfor <analyst@example.com>; Tue, 15 Dec 2026 10:15:00 +0000 (UTC)",
    "from mail-gw.example.com (mail-gw.example.com [203.0.113.12])\tby relay2.example.com (Postfix) with ESMTP id 5C6D7E8F9A\tfor <analyst@example.com>; Tue, 15 Dec 2026 10:14:58 +0000 (UTC)",
    "from [203.0.113.12] (helo=workstation-01.example.com)\tby mail-gw.example.com with ESMTP id 1A2B3C4D5E\tfor <analyst@example.com>; Tue, 15 Dec 2026 10:14:55 +0000 (UTC)"
  ],
  "authentication_results": [
    "mx-edge.example.com;\tspf=fail (mx-edge.example.com: domain of relay.example.com does not designate 203.0.113.12 as permitted sender) smtp.mailfrom=bounce-alert@relay.example.com;\tdkim=none;\tdmarc=fail (p=REJECT) header.from=example.com"
  ],
  "auth_summary": {
    "spf": "fail",
    "dkim": "none",
    "dmarc": "fail"
  },
  "flags": [
    "From (security@example.com) differs from Return-Path (bounce-alert@relay.example.com).",
    "Reply-To (helpdesk@example.com) differs from From (security@example.com).",
    "SPF check did not pass (status=fail).",
    "DKIM check did not pass (status=none).",
    "DMARC check did not pass (status=fail)."
  ],
  "error": null
}
```
