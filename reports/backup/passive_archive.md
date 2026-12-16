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
| 1 | archive_org | example.com | PASSIVE | - | OK |

## Tổng hợp

| Chỉ số | Giá trị |
|---|---|
| total_findings | 1 |

## Phân tích AI & Countermeasures

Không có dữ liệu phân tích AI.

## Ghi chú rủi ro

- Không có ghi chú rủi ro.

## Chi tiết phát hiện

### 1. `archive_org` (PASSIVE)

- **Category:** `organization`
- **Target:** `example.com`
- **Source:** `url_builder`
- **CEH Ref:** `-`
- **Timestamp:** ``
- **Evidence Path:** `-`

```json
{
  "module": "archive_org",
  "target": "example.com",
  "passive": true,
  "available": true,
  "source": "url_builder",
  "wayback_url": "https://web.archive.org/web/*/example.com",
  "cdx_api_url": "https://web.archive.org/cdx/search/cdx?url=example.com/*&output=json&collapse=urlkey&limit=50",
  "urls": [
    "https://web.archive.org/web/*/example.com",
    "https://web.archive.org/cdx/search/cdx?url=example.com/*&output=json&collapse=urlkey&limit=50"
  ],
  "error": null
}
```
