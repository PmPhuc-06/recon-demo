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
| 1 | harvester | example.com | OFFLINE-SAMPLE | - | OK |

## Tổng hợp

| Chỉ số | Giá trị |
|---|---|
| total_findings | 1 |

## Phân tích AI & Countermeasures

Không có dữ liệu phân tích AI.

## Ghi chú rủi ro

- Không có ghi chú rủi ro.

## Chi tiết phát hiện

### 1. `harvester` (OFFLINE-SAMPLE)

- **Category:** `organization`
- **Target:** `example.com`
- **Source:** `offline sample`
- **CEH Ref:** `-`
- **Timestamp:** ``
- **Evidence Path:** `-`

```json
{
  "module": "harvester",
  "target": "example.com",
  "passive": true,
  "available": true,
  "source": "offline sample",
  "source_engine": "crtsh",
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
  "error": null
}
```
