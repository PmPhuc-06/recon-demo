# Báo cáo Reconnaissance: `example.com`

## Thông tin chung

- **Target:** `example.com`
- **Scope snapshot:** `passive`
- **Started at:** `2026-12-23T02:51:50+00:00`
- **Finished at:** `2026-12-23T02:52:00+00:00`
- **Generated at:** `2026-12-23T02:52:00+00:00`

### Danh sách module

| # | Module | Target | Nhãn | CEH Ref | Trạng thái |
|---|---|---|---|---|---|
| 1 | dns_lookup | example.com | OFFLINE-SAMPLE | M02-Ch07-DNS | OK |
| 2 | whois_lookup | example.com | OFFLINE-SAMPLE | M02-Ch07-WHOIS | OK |
| 3 | harvester | example.com | OFFLINE-SAMPLE | M02-Ch11-Automation | OK |
| 4 | reverse_dns | 192.0.2.10 | PASSIVE | M02-Ch07-DNS | ERROR |
| 5 | reverse_dns | 2001:db8::10 | PASSIVE | M02-Ch07-DNS | ERROR |
| 6 | reverse_dns | 198.51.100.25 | PASSIVE | M02-Ch07-DNS | ERROR |
| 7 | ip_geolocation | 192.0.2.10 | OFFLINE-SAMPLE | M02-Ch07-GeoIP | OK |
| 8 | ip_geolocation | 2001:db8::10 | OFFLINE-SAMPLE | M02-Ch07-GeoIP | OK |
| 9 | ip_geolocation | 198.51.100.25 | OFFLINE-SAMPLE | M02-Ch07-GeoIP | OK |
| 10 | archive_org | example.com | PASSIVE | M02-Ch04-Archive | OK |
| 11 | dork | example.com | PASSIVE | M02-Ch03-GoogleHacking | OK |

## Tổng hợp

| Chỉ số | Giá trị |
|---|---|
| categories | {"network": 7, "organization": 4, "system": 0} |
| emails_count | 3 |
| error_sources | ["reverse_dns(192.0.2.10)", "reverse_dns(2001:db8::10)", "reverse_dns(198.51.100.25)"] |
| findings_with_errors | 3 |
| hosts_count | 3 |
| ips_collected | ["192.0.2.10", "2001:db8::10", "198.51.100.25"] |
| ips_count | 3 |
| offline | True |
| total_findings | 11 |

## Phân tích AI & Countermeasures

- **Mode:** `rule-based`

Passive reconnaissance for example.com evaluated 11 finding(s) across 7 module(s). Observed 2 NS record(s), 1 MX record(s), 3 exposed email(s), and 3 enumerated host(s); identified 4 risk item(s) and 4 CEHv13 Module 02 countermeasure(s).

### Risk Items

| Severity | CEH Ref | Title | Evidence |
|---|---|---|---|
| info | M02-Ch07-DNS | Third-party SaaS verification tokens exposed in DNS TXT | Domain verification token detected (Google Site Verification): google-site-verification=sample-demo-token-001 |
| low | M02-Ch07-WHOIS | WHOIS exposes organization or contact email metadata | org=Internet Assigned Numbers Authority, emails=2 |
| medium | M02-Ch11-Automation | Public email addresses harvested from OSINT sources | 3 email(s): admin@example.com, hostmaster@example.com, security@example.com |
| info | M02-Ch11-Automation | Public hostnames/subdomains enumerated via OSINT | 3 host(s): www.example.com, mail.example.com, portal.example.com |

### Countermeasures

- **[M02-Ch07-DNS]** Remove stale TXT verification tokens after domain ownership checks complete.
- **[M02-Ch07-WHOIS]** Enable registrar WHOIS privacy/redaction and use role-based alias emails.
- **[M02-Ch11-Automation]** Conduct phishing awareness training and enforce MFA/FIDO2 for exposed accounts.
- **[M02-Ch11-Automation]** Audit external attack surface inventory and decommission unused subdomains.

### AI Prompt Template

```text
Role: Defensive Security Analyst (CEHv13 Module 02 Footprinting Review)
Target: example.com
Observed Metrics: NS=2, MX=1, Emails=3, Hosts=3, Expiry=2025-08-13T04:00:00Z
Key Passive Observations:
- [INFO] (M02-Ch07-DNS) Third-party SaaS verification tokens exposed in DNS TXT: Domain verification token detected (Google Site Verification): google-site-verification=sample-demo-token-001
- [LOW] (M02-Ch07-WHOIS) WHOIS exposes organization or contact email metadata: org=Internet Assigned Numbers Authority, emails=2
- [MEDIUM] (M02-Ch11-Automation) Public email addresses harvested from OSINT sources: 3 email(s): admin@example.com, hostmaster@example.com, security@example.com
- [INFO] (M02-Ch11-Automation) Public hostnames/subdomains enumerated via OSINT: 3 host(s): www.example.com, mail.example.com, portal.example.com
Task: Summarize exposure priorities and recommend defensive hardening controls.
```

## Ghi chú rủi ro

- [DNS] Strict SPF policy detected (-all): v=spf1 -all
- [DNS] Domain verification token detected (Google Site Verification): google-site-verification=sample-demo-token-001
- [DNS] DMARC policy detected: v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@example.com
- [INFO] Third-party SaaS verification tokens exposed in DNS TXT: Domain verification token detected (Google Site Verification): google-site-verification=sample-demo-token-001
- [LOW] WHOIS exposes organization or contact email metadata: org=Internet Assigned Numbers Authority, emails=2
- [MEDIUM] Public email addresses harvested from OSINT sources: 3 email(s): admin@example.com, hostmaster@example.com, security@example.com
- [INFO] Public hostnames/subdomains enumerated via OSINT: 3 host(s): www.example.com, mail.example.com, portal.example.com

## Chi tiết phát hiện

### 1. `dns_lookup` (OFFLINE-SAMPLE)

- **Category:** `network`
- **Target:** `example.com`
- **Source:** `offline sample`
- **CEH Ref:** `M02-Ch07-DNS`
- **Timestamp:** `2026-12-23T02:51:50+00:00`
- **Evidence Path:** `reports\evidence\dns_lookup_example.com_20261223T025150Z.txt`

```json
{
  "dmarc": {
    "available": true,
    "error": null,
    "module": "dns_lookup",
    "passive": true,
    "record_type": "TXT",
    "records": [
      "v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@example.com"
    ],
    "source": "offline sample",
    "target": "_dmarc.example.com"
  },
  "errors": {},
  "module": "dns_lookup",
  "observations": [
    "Strict SPF policy detected (-all): v=spf1 -all",
    "Domain verification token detected (Google Site Verification): google-site-verification=sample-demo-token-001",
    "DMARC policy detected: v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@example.com"
  ],
  "passive": true,
  "records": {
    "A": {
      "available": true,
      "error": null,
      "module": "dns_lookup",
      "passive": true,
      "record_type": "A",
      "records": [
        "192.0.2.10"
      ],
      "source": "offline sample",
      "target": "example.com"
    },
    "AAAA": {
      "available": true,
      "error": null,
      "module": "dns_lookup",
      "passive": true,
      "record_type": "AAAA",
      "records": [
        "2001:db8::10"
      ],
      "source": "offline sample",
      "target": "example.com"
    },
    "CNAME": {
      "available": true,
      "error": null,
      "module": "dns_lookup",
      "passive": true,
      "record_type": "CNAME",
      "records": [],
      "source": "offline sample",
      "target": "example.com"
    },
    "MX": {
      "available": true,
      "error": null,
      "module": "dns_lookup",
      "passive": true,
      "record_type": "MX",
      "records": [
        "10 mail.example.com."
      ],
      "source": "offline sample",
      "target": "example.com"
    },
    "NS": {
      "available": true,
      "error": null,
      "module": "dns_lookup",
      "passive": true,
      "record_type": "NS",
      "records": [
        "a.iana-servers.net.",
        "b.iana-servers.net."
      ],
      "source": "offline sample",
      "target": "example.com"
    },
    "SOA": {
      "available": true,
      "error": null,
      "module": "dns_lookup",
      "passive": true,
      "record_type": "SOA",
      "records": [
        "ns.icann.org. noc.dns.icann.org. 2024081401 7200 3600 1209600 3600"
      ],
      "source": "offline sample",
      "target": "example.com"
    },
    "TXT": {
      "available": true,
      "error": null,
      "module": "dns_lookup",
      "passive": true,
      "record_type": "TXT",
      "records": [
        "v=spf1 -all",
        "google-site-verification=sample-demo-token-001"
      ],
      "source": "offline sample",
      "target": "example.com"
    }
  },
  "source": "offline sample",
  "target": "example.com"
}
```

### 2. `whois_lookup` (OFFLINE-SAMPLE)

- **Category:** `organization`
- **Target:** `example.com`
- **Source:** `offline sample`
- **CEH Ref:** `M02-Ch07-WHOIS`
- **Timestamp:** `2026-12-23T02:51:50+00:00`
- **Evidence Path:** `reports\evidence\whois_lookup_example.com_20261223T025150Z.txt`

```json
{
  "available": true,
  "data": {
    "creation_date": "1995-08-14T04:00:00Z",
    "dnssec": "signedDelegation",
    "domain_name": "example.com",
    "emails": [
      "abuse@iana.org",
      "hostmaster@example.com"
    ],
    "expiry_date": "2025-08-13T04:00:00Z",
    "name_servers": [
      "a.iana-servers.net",
      "b.iana-servers.net"
    ],
    "raw": "   Domain Name: EXAMPLE.COM\n   Registry Domain ID: 2336799_DOMAIN_COM-VRSN\n   Registrar WHOIS Server: whois.iana.org\n   Registrar URL: http://www.iana.org\n   Updated Date: 2024-08-14T07:01:44Z\n   Creation Date: 1995-08-14T04:00:00Z\n   Registry Expiry Date: 2025-08-13T04:00:00Z\n   Registrar: Reserved-Internet Assigned Numbers Authority\n   Registrar IANA ID: 376\n   Registrar Abuse Contact Email: abuse@iana.org\n   Registrar Abuse Contact Phone: +1.3108239358\n   Domain Status: clientDeleteProhibited https://icann.org/epp#clientDeleteProhibited\n   Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited\n   Domain Status: clientUpdateProhibited https://icann.org/epp#clientUpdateProhibited\n   Registrant Organization: Internet Assigned Numbers Authority\n   Registrant Country: US\n   Registrant Email: hostmaster@example.com\n   Name Server: A.IANA-SERVERS.NET\n   Name Server: B.IANA-SERVERS.NET\n   DNSSEC: signedDelegation\n   URL of the ICANN Whois Inaccuracy Complaint Form: https://www.icann.org/wicf/\n>>> Last update of whois database: 2026-12-15T00:00:00Z <<<\n",
    "registrant_country": "US",
    "registrant_org": "Internet Assigned Numbers Authority",
    "registrar": "Reserved-Internet Assigned Numbers Authority",
    "status": [
      "clientDeleteProhibited",
      "clientTransferProhibited",
      "clientUpdateProhibited"
    ],
    "updated_date": "2024-08-14T07:01:44Z"
  },
  "error": null,
  "module": "whois_lookup",
  "passive": true,
  "source": "offline sample",
  "target": "example.com"
}
```

### 3. `harvester` (OFFLINE-SAMPLE)

- **Category:** `organization`
- **Target:** `example.com`
- **Source:** `offline sample`
- **CEH Ref:** `M02-Ch11-Automation`
- **Timestamp:** `2026-12-23T02:51:50+00:00`
- **Evidence Path:** `reports\evidence\harvester_example.com_20261223T025150Z.txt`

```json
{
  "available": true,
  "data": {
    "emails": [
      "admin@example.com",
      "hostmaster@example.com",
      "security@example.com"
    ],
    "hosts": [
      "www.example.com",
      "mail.example.com",
      "portal.example.com"
    ],
    "ips": [
      "192.0.2.10",
      "198.51.100.25"
    ],
    "urls": [
      "https://www.example.com/",
      "https://portal.example.com/login"
    ]
  },
  "error": null,
  "module": "harvester",
  "passive": true,
  "source": "offline sample",
  "source_engine": "crtsh",
  "target": "example.com"
}
```

### 4. `reverse_dns` (PASSIVE)

- **Category:** `network`
- **Target:** `192.0.2.10`
- **Source:** `socket.gethostbyaddr`
- **CEH Ref:** `M02-Ch07-DNS`
- **Timestamp:** `2026-12-23T02:51:55+00:00`
- **Evidence Path:** `reports\evidence\reverse_dns_192.0.2.10_20261223T025155Z.txt`
- **ERROR:** `[Errno 11004] host not found`

```json
{
  "addresses": [],
  "aliases": [],
  "available": true,
  "error": "[Errno 11004] host not found",
  "hostname": null,
  "module": "reverse_dns",
  "passive": true,
  "source": "socket.gethostbyaddr",
  "target": "192.0.2.10"
}
```

### 5. `reverse_dns` (PASSIVE)

- **Category:** `network`
- **Target:** `2001:db8::10`
- **Source:** `socket.gethostbyaddr`
- **CEH Ref:** `M02-Ch07-DNS`
- **Timestamp:** `2026-12-23T02:51:55+00:00`
- **Evidence Path:** `reports\evidence\reverse_dns_2001_db8_10_20261223T025155Z.txt`
- **ERROR:** `[Errno 11004] host not found`

```json
{
  "addresses": [],
  "aliases": [],
  "available": true,
  "error": "[Errno 11004] host not found",
  "hostname": null,
  "module": "reverse_dns",
  "passive": true,
  "source": "socket.gethostbyaddr",
  "target": "2001:db8::10"
}
```

### 6. `reverse_dns` (PASSIVE)

- **Category:** `network`
- **Target:** `198.51.100.25`
- **Source:** `socket.gethostbyaddr`
- **CEH Ref:** `M02-Ch07-DNS`
- **Timestamp:** `2026-12-23T02:51:59+00:00`
- **Evidence Path:** `reports\evidence\reverse_dns_198.51.100.25_20261223T025159Z.txt`
- **ERROR:** `[Errno 11004] host not found`

```json
{
  "addresses": [],
  "aliases": [],
  "available": true,
  "error": "[Errno 11004] host not found",
  "hostname": null,
  "module": "reverse_dns",
  "passive": true,
  "source": "socket.gethostbyaddr",
  "target": "198.51.100.25"
}
```

### 7. `ip_geolocation` (OFFLINE-SAMPLE)

- **Category:** `network`
- **Target:** `192.0.2.10`
- **Source:** `offline sample`
- **CEH Ref:** `M02-Ch07-GeoIP`
- **Timestamp:** `2026-12-23T02:51:59+00:00`
- **Evidence Path:** `reports\evidence\ip_geolocation_192.0.2.10_20261223T025159Z.txt`

```json
{
  "available": true,
  "data": {
    "asn": "AS64496",
    "city": "Los Angeles",
    "country": "United States",
    "country_code": "US",
    "ip": "192.0.2.10",
    "latitude": 34.0522,
    "longitude": -118.2437,
    "note": "RFC 5737 TEST-NET-1 synthetic sample",
    "org": "TEST-NET-1 Documentation Prefix",
    "region": "California",
    "timezone": "America/Los_Angeles"
  },
  "error": null,
  "module": "ip_geolocation",
  "passive": true,
  "source": "offline sample",
  "target": "192.0.2.10"
}
```

### 8. `ip_geolocation` (OFFLINE-SAMPLE)

- **Category:** `network`
- **Target:** `2001:db8::10`
- **Source:** `offline sample`
- **CEH Ref:** `M02-Ch07-GeoIP`
- **Timestamp:** `2026-12-23T02:51:59+00:00`
- **Evidence Path:** `reports\evidence\ip_geolocation_2001_db8_10_20261223T025159Z.txt`

```json
{
  "available": true,
  "data": {
    "asn": "AS64496",
    "city": "Los Angeles",
    "country": "United States",
    "country_code": "US",
    "ip": "2001:db8::10",
    "latitude": 34.0522,
    "longitude": -118.2437,
    "note": "RFC 3849 IPv6 documentation prefix synthetic sample",
    "org": "TEST-NET-1 Documentation Prefix",
    "region": "California",
    "timezone": "America/Los_Angeles"
  },
  "error": null,
  "module": "ip_geolocation",
  "passive": true,
  "source": "offline sample",
  "target": "2001:db8::10"
}
```

### 9. `ip_geolocation` (OFFLINE-SAMPLE)

- **Category:** `network`
- **Target:** `198.51.100.25`
- **Source:** `offline sample`
- **CEH Ref:** `M02-Ch07-GeoIP`
- **Timestamp:** `2026-12-23T02:52:00+00:00`
- **Evidence Path:** `reports\evidence\ip_geolocation_198.51.100.25_20261223T025159Z.txt`

```json
{
  "available": true,
  "data": {
    "asn": "AS64497",
    "city": "Singapore",
    "country": "Singapore",
    "country_code": "SG",
    "ip": "198.51.100.25",
    "latitude": 1.3521,
    "longitude": 103.8198,
    "note": "RFC 5737 TEST-NET-2 synthetic sample",
    "org": "TEST-NET-2 Documentation Prefix",
    "region": "Central Singapore",
    "timezone": "Asia/Singapore"
  },
  "error": null,
  "module": "ip_geolocation",
  "passive": true,
  "source": "offline sample",
  "target": "198.51.100.25"
}
```

### 10. `archive_org` (PASSIVE)

- **Category:** `organization`
- **Target:** `example.com`
- **Source:** `url_builder`
- **CEH Ref:** `M02-Ch04-Archive`
- **Timestamp:** `2026-12-23T02:52:00+00:00`
- **Evidence Path:** `reports\evidence\archive_org_example.com_20261223T025200Z.txt`

```json
{
  "available": true,
  "cdx_api_url": "https://web.archive.org/cdx/search/cdx?url=example.com/*&output=json&collapse=urlkey&limit=50",
  "error": null,
  "module": "archive_org",
  "passive": true,
  "source": "url_builder",
  "target": "example.com",
  "urls": [
    "https://web.archive.org/web/*/example.com",
    "https://web.archive.org/cdx/search/cdx?url=example.com/*&output=json&collapse=urlkey&limit=50"
  ],
  "wayback_url": "https://web.archive.org/web/*/example.com"
}
```

### 11. `dork` (PASSIVE)

- **Category:** `organization`
- **Target:** `example.com`
- **Source:** `dork_builder`
- **CEH Ref:** `M02-Ch03-GoogleHacking`
- **Timestamp:** `2026-12-23T02:52:00+00:00`
- **Evidence Path:** `reports\evidence\dork_example.com_20261223T025200Z.txt`

```json
{
  "available": true,
  "module": "dork",
  "passive": true,
  "queries": [
    {
      "available": true,
      "error": null,
      "module": "dork",
      "operators": [
        {
          "note": null,
          "operator": "site",
          "status": "active",
          "value": "example.com"
        },
        {
          "note": null,
          "operator": "filetype",
          "status": "active",
          "value": "pdf"
        }
      ],
      "passive": true,
      "query": "site:example.com filetype:pdf",
      "source": "dork_builder",
      "status": "active"
    },
    {
      "available": true,
      "error": null,
      "module": "dork",
      "operators": [
        {
          "note": null,
          "operator": "site",
          "status": "active",
          "value": "example.com"
        },
        {
          "note": null,
          "operator": "inurl",
          "status": "active",
          "value": "admin"
        }
      ],
      "passive": true,
      "query": "site:example.com inurl:admin",
      "source": "dork_builder",
      "status": "active"
    }
  ],
  "source": "dork_builder",
  "target": "example.com"
}
```
