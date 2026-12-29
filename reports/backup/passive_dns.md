# Báo cáo Reconnaissance: `example.com`

## Thông tin chung

- **Target:** `example.com`
- **Scope snapshot:** `passive`
- **Started at:** ``
- **Finished at:** ``
- **Generated at:** ``

### Danh sách module

| # | Module | Target | Nhãn | CEH Ref | Trạng thái |
|---|---|---|---|---|---|
| 1 | dns_lookup | example.com | OFFLINE-SAMPLE | - | OK |

## Tổng hợp

| Chỉ số | Giá trị |
|---|---|
| total_findings | 1 |

## Phân tích AI & Countermeasures

Không có dữ liệu phân tích AI.

## Ghi chú rủi ro

- Không có ghi chú rủi ro.

## Chi tiết phát hiện

### 1. `dns_lookup` (OFFLINE-SAMPLE)

- **Category:** `network`
- **Target:** `example.com`
- **Source:** `offline sample`
- **CEH Ref:** `-`
- **Timestamp:** ``
- **Evidence Path:** `-`

```json
{
  "module": "dns_lookup",
  "target": "example.com",
  "passive": true,
  "source": "offline sample",
  "records": {
    "A": {
      "module": "dns_lookup",
      "target": "example.com",
      "record_type": "A",
      "passive": true,
      "available": true,
      "source": "offline sample",
      "status": "NOERROR",
      "ttl": null,
      "command": "offline sample",
      "raw": "192.0.2.10",
      "records": [
        "192.0.2.10"
      ],
      "error": null
    },
    "AAAA": {
      "module": "dns_lookup",
      "target": "example.com",
      "record_type": "AAAA",
      "passive": true,
      "available": true,
      "source": "offline sample",
      "status": "NOERROR",
      "ttl": null,
      "command": "offline sample",
      "raw": "2001:db8::10",
      "records": [
        "2001:db8::10"
      ],
      "error": null
    },
    "MX": {
      "module": "dns_lookup",
      "target": "example.com",
      "record_type": "MX",
      "passive": true,
      "available": true,
      "source": "offline sample",
      "status": "NOERROR",
      "ttl": null,
      "command": "offline sample",
      "raw": "10 mail.example.com.",
      "records": [
        "10 mail.example.com."
      ],
      "error": null
    },
    "NS": {
      "module": "dns_lookup",
      "target": "example.com",
      "record_type": "NS",
      "passive": true,
      "available": true,
      "source": "offline sample",
      "status": "NOERROR",
      "ttl": null,
      "command": "offline sample",
      "raw": "a.iana-servers.net.\nb.iana-servers.net.",
      "records": [
        "a.iana-servers.net.",
        "b.iana-servers.net."
      ],
      "error": null
    },
    "TXT": {
      "module": "dns_lookup",
      "target": "example.com",
      "record_type": "TXT",
      "passive": true,
      "available": true,
      "source": "offline sample",
      "status": "NOERROR",
      "ttl": null,
      "command": "offline sample",
      "raw": "v=spf1 -all\ngoogle-site-verification=sample-demo-token-001",
      "records": [
        "v=spf1 -all",
        "google-site-verification=sample-demo-token-001"
      ],
      "error": null
    },
    "SOA": {
      "module": "dns_lookup",
      "target": "example.com",
      "record_type": "SOA",
      "passive": true,
      "available": true,
      "source": "offline sample",
      "status": "NOERROR",
      "ttl": null,
      "command": "offline sample",
      "raw": "ns.icann.org. noc.dns.icann.org. 2024081401 7200 3600 1209600 3600",
      "records": [
        "ns.icann.org. noc.dns.icann.org. 2024081401 7200 3600 1209600 3600"
      ],
      "error": null
    },
    "CNAME": {
      "module": "dns_lookup",
      "target": "example.com",
      "record_type": "CNAME",
      "passive": true,
      "available": true,
      "source": "offline sample",
      "status": "NOERROR",
      "ttl": null,
      "command": "offline sample",
      "raw": "",
      "records": [],
      "error": null
    }
  },
  "dmarc": {
    "module": "dns_lookup",
    "target": "_dmarc.example.com",
    "record_type": "TXT",
    "passive": true,
    "available": true,
    "source": "offline sample",
    "status": "NOERROR",
    "ttl": null,
    "command": "offline sample",
    "raw": "v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@example.com",
    "records": [
      "v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@example.com"
    ],
    "error": null
  },
  "observations": [
    "Strict SPF policy detected (-all): v=spf1 -all",
    "Domain verification token detected (Google Site Verification): google-site-verification=sample-demo-token-001",
    "DMARC policy detected: v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@example.com"
  ],
  "errors": {}
}
```
