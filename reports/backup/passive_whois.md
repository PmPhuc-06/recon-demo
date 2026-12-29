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
| 1 | whois_lookup | example.com | OFFLINE-SAMPLE | - | OK |

## Tổng hợp

| Chỉ số | Giá trị |
|---|---|
| total_findings | 1 |

## Phân tích AI & Countermeasures

Không có dữ liệu phân tích AI.

## Ghi chú rủi ro

- Không có ghi chú rủi ro.

## Chi tiết phát hiện

### 1. `whois_lookup` (OFFLINE-SAMPLE)

- **Category:** `organization`
- **Target:** `example.com`
- **Source:** `offline sample`
- **CEH Ref:** `-`
- **Timestamp:** ``
- **Evidence Path:** `-`

```json
{
  "module": "whois_lookup",
  "target": "example.com",
  "passive": true,
  "available": true,
  "source": "offline sample",
  "data": {
    "domain_name": "example.com",
    "registry_domain_id": "2336799_DOMAIN_COM-VRSN",
    "registrar": "Reserved-Internet Assigned Numbers Authority",
    "creation_date": "1995-08-14T04:00:00Z",
    "updated_date": "2024-08-14T07:01:44Z",
    "expiry_date": "2025-08-13T04:00:00Z",
    "name_servers": [
      "a.iana-servers.net",
      "b.iana-servers.net"
    ],
    "status": [
      "clientDeleteProhibited",
      "clientTransferProhibited",
      "clientUpdateProhibited"
    ],
    "registrant_name": null,
    "registrant_org": "Internet Assigned Numbers Authority",
    "registrant_country": "US",
    "registrant_email": "hostmaster@example.com",
    "registrant_phone": null,
    "redacted_fields": [],
    "emails": [
      "abuse@iana.org",
      "hostmaster@example.com"
    ],
    "dnssec": "signedDelegation",
    "raw": "   Domain Name: EXAMPLE.COM\n   Registry Domain ID: 2336799_DOMAIN_COM-VRSN\n   Registrar WHOIS Server: whois.iana.org\n   Registrar URL: http://www.iana.org\n   Updated Date: 2024-08-14T07:01:44Z\n   Creation Date: 1995-08-14T04:00:00Z\n   Registry Expiry Date: 2025-08-13T04:00:00Z\n   Registrar: Reserved-Internet Assigned Numbers Authority\n   Registrar IANA ID: 376\n   Registrar Abuse Contact Email: abuse@iana.org\n   Registrar Abuse Contact Phone: +1.3108239358\n   Domain Status: clientDeleteProhibited https://icann.org/epp#clientDeleteProhibited\n   Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited\n   Domain Status: clientUpdateProhibited https://icann.org/epp#clientUpdateProhibited\n   Registrant Organization: Internet Assigned Numbers Authority\n   Registrant Country: US\n   Registrant Email: hostmaster@example.com\n   Name Server: A.IANA-SERVERS.NET\n   Name Server: B.IANA-SERVERS.NET\n   DNSSEC: signedDelegation\n   URL of the ICANN Whois Inaccuracy Complaint Form: https://www.icann.org/wicf/\n>>> Last update of whois database: 2026-12-15T00:00:00Z <<<\n"
  },
  "error": null
}
```
