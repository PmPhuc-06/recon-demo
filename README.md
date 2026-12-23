# recon-demo — Công cụ CLI Thu thập thông tin (CEHv13 Module 02)

## 1. Giới thiệu & Bảng ánh xạ CEHv13 Module 02

`recon-demo` là công cụ dòng lệnh (CLI) viết bằng Python 3.10+ phục vụ học tập và thực hành **CEHv13 Module 02: Footprinting and Reconnaissance**. Dự án minh họa có kiểm soát các kỹ thuật thu thập thông tin thụ động (Passive Reconnaissance), thu thập thông tin chủ động trong phạm vi phòng lab (Active Reconnaissance), phân tích tiêu đề email ngoại tuyến, lập kế hoạch nhận thức an toàn thông tin (Awareness Only), tổng hợp báo cáo đa định dạng (JSON, Markdown, HTML offline) và phân tích phát hiện hỗ trợ AI.

### Phân biệt Passive Recon và Active Recon

- **Passive Reconnaissance (Thu thập thụ động)**: Thu thập thông tin từ các nguồn công khai, bên thứ ba hoặc bản ghi hạ tầng phân tán mà **không gửi gói tin thăm dò trực tiếp tới dịch vụ/cổng trên máy chủ mục tiêu**.
  - **Vì sao WHOIS và DNS là Passive?** Khi truy vấn WHOIS (qua máy chủ `whois.iana.org` / nhà đăng ký tên miền) hoặc truy vấn DNS thông thường (qua máy chủ DNS đệ quy công cộng hoặc bộ nhớ đệm DNS), truy vấn được gửi tới cơ sở dữ liệu đăng ký tên miền và hệ thống phân giải tên miền trung gian, không thiết lập kết nối trực tiếp tới máy chủ web/ứng dụng của mục tiêu.
- **Active Reconnaissance (Thu thập chủ động)**: Tương tác trực tiếp bằng gói tin mạng tới địa chỉ IP/cổng của mục tiêu (như quét cổng TCP `port_scan`, dò tuyến `traceroute`, hoặc truy vấn trực tiếp máy chủ DNS nội bộ `dns_active`). Hoạt động này để lại dấu vết trên tường lửa/IDS của mục tiêu nên **chỉ được phép thực hiện trong phạm vi phòng lab đã cấp phép**.

### Bảng ánh xạ CEHv13 Module 02 sang Module Code

| Nội dung CEHv13 Module 02 | Mã tham chiếu (`ceh_ref`) | Module Python | Chế độ |
|---|---|---|---|
| Google Hacking / Search Engines | `M02-Ch03-GoogleHacking` | `src/recon_demo/passive/dork.py` | Passive |
| Website Footprinting / Archive.org | `M02-Ch04-Archive` | `src/recon_demo/passive/archive_org.py` | Passive |
| WHOIS Footprinting | `M02-Ch07-WHOIS` | `src/recon_demo/passive/whois_lookup.py` | Passive |
| DNS Footprinting (Passive & AI Observations) | `M02-Ch07-DNS` | `src/recon_demo/passive/dns_lookup.py`, `reverse_dns.py` | Passive |
| IP Geolocation | `M02-Ch07-GeoIP` | `src/recon_demo/passive/ip_geolocation.py` | Passive |
| DNS Interrogation (Lab Server) | `M02-Ch07-DNS-Active` | `src/recon_demo/active/dns_active.py` | Active (Lab) |
| Network Path Discovery (Traceroute) | `M02-Ch07-Traceroute` | `src/recon_demo/active/traceroute.py` | Active (Lab) |
| Port & Service Discovery (Bounded TCP) | `M02-Ch07-PortScan` | `src/recon_demo/active/port_scan.py` | Active (Lab) |
| Email Footprinting (Header Analysis) | `M02-Ch09-EmailHeader` | `src/recon_demo/active/email_header.py` | Passive (Offline `.eml`) |
| Social Engineering Awareness | `M02-Ch10-Awareness` | `src/recon_demo/awareness/se_plan.py` | Passive (Plan only) |
| Automated OSINT & AI Footprinting | `M02-Ch11-Automation`, `M02-Ch11-AI` | `passive/harvester.py`, `orchestrator.py`, `ai_analyzer.py` | Passive |

---

## 2. Yêu cầu hệ thống & Cài đặt công cụ ngoài

### Yêu cầu cốt lõi
- **Python**: 3.10 trở lên (sử dụng thư viện chuẩn + `PyYAML` + `pytest`).
- Chế độ `--offline` hoạt động 100% không cần công cụ ngoài và không cần kết nối Internet.

### Cài đặt công cụ ngoài tùy chọn (`dig`, `whois`, `traceroute`, `theHarvester`)

- **Windows**:
  - `nslookup` và `tracert` có sẵn trong Windows (`C:\Windows\System32\`).
  - `dig` (ISC BIND Tools) / `whois` (Sysinternals `whois.exe`): cài qua `winget` hoặc Chocolatey nếu cần chạy online:
    ```powershell
    winget install ISC.Bind
    ```
  - `theHarvester`:
    ```powershell
    pip install theHarvester
    ```
- **Linux (Debian / Ubuntu)**:
  ```bash
  sudo apt update
  sudo apt install -y dnsutils whois traceroute theharvester
  ```
- **macOS (Homebrew)**:
  ```bash
  brew install bind whois
  pip3 install theHarvester
  ```
  *(Lưu ý: `traceroute` và `whois` có sẵn trên hầu hết phiên bản macOS).*

---

## 3. Cài đặt dự án

1. Tạo và kích hoạt môi trường ảo Python:
   - **Windows (PowerShell)**:
     ```powershell
     python -m venv venv
     .\venv\Scripts\Activate.ps1
     ```
   - **Linux / macOS**:
     ```bash
     python3 -m venv venv
     source venv/bin/activate
     ```

2. Cài đặt thư viện phụ thuộc và gói `recon_demo` ở chế độ editable:
   ```powershell
   pip install -r requirements.txt
   pip install -e .
   ```

3. Thiết lập biến môi trường token xác thực (bắt buộc nếu chạy module `active`):
   - **Windows (PowerShell)**:
     ```powershell
     $env:RECON_AUTH_TOKEN = "lab-secret-token"
     ```
   - **Linux / macOS**:
     ```bash
     export RECON_AUTH_TOKEN="lab-secret-token"
     ```

4. Kiểm tra môi trường bằng lệnh `doctor`:
   ```powershell
   python -m recon_demo doctor
   ```
   *(Nếu hệ thống cho phép thực thi wrapper CLI, có thể dùng trực tiếp `recon-demo doctor`; trên Windows có chính sách Application Control chặn `.exe` trong `venv\Scripts\`, dùng `python -m recon_demo ...` để gọi tương đương).*

---

## 4. Cấu hình `config/scopes.yaml`

File `config/scopes.yaml` định nghĩa ranh giới phạm vi, giới hạn cổng quét, điều tiết tần suất và cấu hình báo cáo mặc định:

```yaml
passive:
  allowed_domains:
    - example.com
    - lab.local

active:
  allowed_domains:
    - lab.local
    - localhost
  allowed_cidrs:
    - 127.0.0.0/8
    - ::1/128
    - 192.168.56.0/24
  max_ports: 20

rate_limit:
  requests_per_minute: 10

report:
  default_format: md
  output_dir: reports/
```

---

## 5. Phạm vi, ủy quyền và đạo đức

- **Kiểm soát phạm vi thụ động (`ScopeGuard.require_passive`)**: Chỉ chấp nhận tên miền khớp chính xác hoặc subdomain hợp lệ (`domain == allowed` hoặc `domain.endswith("." + allowed)`). Tên miền giả mạo ranh giới như `evilexample.com` hoặc `lab.local.evil.com` bị từ chối với `PermissionError` (mã thoát `2`).
- **Kiểm tra định dạng đầu vào (`validators.py`)**: Tên miền phải đạt chuẩn RFC 1123 (`<= 253` ký tự, mỗi label `1-63` ký tự, cấm bắt đầu bằng `-` hoặc `/`). Loại bản ghi DNS kiểm tra qua danh sách trắng (`A`, `AAAA`, `MX`, `NS`, `TXT`, `CNAME`, `SOA`, `SRV`, `PTR`, `CAA`). Danh sách cổng giới hạn biên `1-65535` và tối đa `max_ports = 20`.
- **Ủy quyền hai lớp cho Active Recon (`ScopeGuard.require_active`)**: Kiểm tra tuần tự:
  1. Cờ `--authorized` bắt buộc phải được bật.
  2. Biến môi trường `RECON_AUTH_TOKEN` khác rỗng và khớp token truyền vào thông qua `hmac.compare_digest` (so sánh hằng thời gian).
  3. Mục tiêu thuộc phạm vi lab (`127.0.0.0/8`, `::1/128`, `192.168.56.0/24`, `lab.local`, `localhost`). Nếu mục tiêu là tên miền, `ScopeGuard` phân giải mọi bản ghi `A`/`AAAA` bằng `socket.getaddrinfo`, xác minh mọi IP đều nằm trong `active.allowed_cidrs`, và trả về IP đã xác minh để module active kết nối trực tiếp tới IP đó.
- **An toàn thực thi & Chứng cứ**: Mọi binary ngoài đi qua `core/safe_exec.py` (`shell=False`, danh sách argv, cắt `stdout` 4000 và `stderr` 1000 ký tự). Chứng cứ lưu tại `reports/evidence/` kèm băm `SHA-256` ở dòng đầu tiên.
- **Đạo đức nghề nghiệp**: Chỉ dùng công cụ trên tên miền mẫu (`example.com`) hoặc mạng phòng lab tự dựng (`127.0.0.1`, `::1`, `localhost`, `192.168.56.0/24`, `lab.local`) với sự cho phép rõ ràng.

---

## 6. Cấu trúc thư mục thực tế

```text
Module_2/
├── .gitignore                                # Loại trừ venv, cache, reports/* (giữ .gitkeep và reports/backup/)
├── pyproject.toml                            # Cấu hình gói recon_demo, script recon-demo, src layout, python>=3.10
├── README.md                                 # Tài liệu chính thức tiếng Việt của dự án
├── requirements.txt                          # Thư viện phụ thuộc (PyYAML, pytest)
├── config/
│   └── scopes.yaml                           # Cấu hình phạm vi passive/active, max_ports, rate_limit, report
├── samples/
│   ├── .gitkeep                              # Giữ thư mục samples trong Git
│   ├── sample_dns.json                       # Dữ liệu DNS mẫu (example.com, lab.local, IP RFC 5737)
│   ├── sample_email.eml                      # Thư điện tử mẫu có 4 header Received và lỗi SPF fail
│   ├── sample_geoip.json                     # Dữ liệu GeoIP mẫu dùng dải IP RFC 5737
│   ├── sample_harvester.json                 # Dữ liệu OSINT mẫu cho theHarvester (example.com, lab.local)
│   └── sample_whois.txt                      # Dữ liệu WHOIS mẫu của example.com
├── scripts/
│   ├── .gitkeep                              # Giữ thư mục scripts trong Git
│   ├── demo_active_lab.ps1 / .sh             # Kịch bản demo active lab (HTTP server 8080 + portscan + traceroute)
│   ├── demo_email_awareness.ps1 / .sh        # Kịch bản demo phân tích email-header và sinh awareness plan
│   ├── demo_passive.ps1 / .sh                # Kịch bản demo các lệnh passive đơn lẻ xuất Markdown
│   ├── demo_pipeline.ps1 / .sh               # Kịch bản demo pipeline tự động xuất HTML dashboard
│   ├── lab_dns_server.py                     # Máy chủ DNS UDP tối thiểu cho lab localhost (127.0.0.1:53)
│   └── make_backup.ps1 / .sh                 # Sinh bộ báo cáo dự phòng cho cả 4 kịch bản demo vào reports/backup/
├── reports/
│   ├── .gitkeep                              # Giữ thư mục reports trong Git
│   └── backup/                               # Chứa bộ đầu ra dự phòng cho passive, pipeline, active lab (portscan/traceroute/dns), email & awareness
├── src/recon_demo/
│   ├── __init__.py                           # Khai báo phiên bản gói recon_demo
│   ├── __main__.py                           # Điểm vào cho lệnh python -m recon_demo
│   ├── ai_analyzer.py                        # Phân tích rule-based và chế độ online AI fallback
│   ├── cli.py                                # Giao diện dòng lệnh argparse cho toàn bộ subcommands
│   ├── models.py                             # Dataclass Finding và ReconReport (finalize / generated_at)
│   ├── orchestrator.py                       # Điều phối pipeline thu thập thụ động 9 bước
│   ├── core/
│   │   ├── __init__.py                       # Export các hàm/lớp lõi trong core
│   │   ├── evidence.py                       # Lưu và kiểm chứng file chứng cứ kèm SHA-256 ở dòng đầu
│   │   ├── logger.py                         # Ghi log đồng thời ra stderr và reports/recon.log
│   │   ├── rate_limiter.py                   # Bộ giới hạn tần suất dùng time.monotonic()
│   │   ├── safe_exec.py                      # Gọi binary ngoài an toàn (shell=False, cắt output)
│   │   ├── scope_guard.py                    # Kiểm soát phạm vi passive/active và xác thực hmac.compare_digest
│   │   └── validators.py                     # Kiểm tra hostname RFC 1123, DNS record whitelist, parse_ports
│   ├── passive/
│   │   ├── __init__.py                       # Khởi tạo gói passive
│   │   ├── archive_org.py                    # Dựng URL tra cứu web.archive.org và CDX API (không gửi request)
│   │   ├── dns_lookup.py                     # Tra cứu DNS (dig -> nslookup -> socket) + kiểm tra SPF/DMARC
│   │   ├── dork.py                           # Dựng và kiểm tra Google Dork + đánh dấu toán tử deprecated
│   │   ├── harvester.py                      # Wrapper theHarvester với whitelist nguồn công khai và offline
│   │   ├── ip_geolocation.py                 # Tra cứu GeoIP offline từ sample hoặc qua RECON_GEOIP_URL
│   │   ├── reverse_dns.py                    # Tra cứu PTR bằng socket.gethostbyaddr
│   │   └── whois_lookup.py                   # Phân tích WHOIS (offline sample, binary whois, TCP/43 fallback)
│   ├── active/
│   │   ├── __init__.py                       # Khởi tạo gói active
│   │   ├── dns_active.py                     # Truy vấn DNS trong lab scope (dig/nslookup)
│   │   ├── email_header.py                   # Phân tích file .eml offline, chặn path traversal
│   │   ├── port_scan.py                      # Quét cổng TCP connect giới hạn trong lab scope
│   │   └── traceroute.py                     # Wrapper tracert/traceroute và phân tích hop/RTT
│   ├── awareness/
│   │   ├── __init__.py                       # Khởi tạo gói awareness
│   │   └── se_plan.py                        # Sinh simulation_plan.md và awareness_report.md (chỉ phòng thủ)
│   └── reporting/
│       ├── __init__.py                       # Khởi tạo gói reporting
│       ├── html_report.py                    # Xuất Dashboard HTML 100% offline, CSS inline, html.escape
│       ├── json_report.py                    # Xuất JSON (schema_version=1, sort_keys=True) và load_report
│       └── markdown_report.py                # Xuất Markdown với hàng rào backtick động
└── tests/
    ├── .gitkeep                              # Giữ thư mục tests trong Git
    ├── test_ai_analyzer.py                   # Kiểm thử ai_analyzer (rule-based và fallback)
    ├── test_cli.py                           # Kiểm thử mã thoát CLI 0/1/2 và chặn flag injection
    ├── test_dns.py                           # Kiểm thử dns_lookup, SPF/DMARC và fallback nslookup
    ├── test_dork.py                          # Kiểm thử build_dork và toán tử deprecated
    ├── test_email_header.py                  # Kiểm thử email_header, RFC 2047 non-ASCII và path traversal
    ├── test_harvester.py                     # Kiểm thử harvester whitelist, limit và JSON parser
    ├── test_logger.py                        # Kiểm thử ghi và flush log vào reports/recon.log
    ├── test_port_scan.py                     # Kiểm thử port_scan trên socket loopback thật
    ├── test_reporting.py                     # Kiểm thử JSON/MD/HTML escape, fence động và generated_at
    ├── test_scope_guard.py                   # Kiểm thử ScopeGuard passive/active và hmac.compare_digest
    ├── test_validators.py                    # Kiểm thử is_valid_hostname, validate_dns_record, parse_ports
    └── test_whois.py                         # Kiểm thử parse_whois_text và TCP/43 fallback
```

---

## 7. Hướng dẫn sử dụng từng lệnh

### Quy ước mã thoát (Exit Codes)
- `0`: Thực thi thành công.
- `1`: Lỗi tham số (kể cả `--source`/`--limit` của `pipeline` được validate sớm), sai định dạng đầu vào/schema JSON, vượt giới hạn cổng hoặc lỗi tệp.
- `2`: Bị từ chối do vi phạm phạm vi (`scope`), thiếu `--authorized`, sai `RECON_AUTH_TOKEN`, hoặc lỗi cú pháp CLI.

### Cờ chung
- `--format {json,md,html}`: Chọn định dạng xuất báo cáo (mặc định `json`). Lệnh `doctor` không dùng `--format`/`--out`.
- `--out <PATH>`: Ghi đầu ra ra tệp thay vì in ra stdout; khi in ra stdout trên Windows, CLI tự chuyển sang UTF-8 nếu code page không hiển thị được tiếng Việt.

### Chi tiết từng lệnh

1. **`doctor` — Kiểm tra môi trường**
   ```powershell
   python -m recon_demo doctor
   ```
   Đầu ra rút gọn:
   ```text
   Check                  Status   Detail
   ---------------------- -------- ----------------------------------------
   dig                    MISSING  optional for offline mode
   nslookup               OK       C:\WINDOWS\system32\nslookup.EXE
   scopes.yaml            OK       passive=2 domain(s), active=2 CIDR(s)
   samples/*              OK       ...\samples
   ```

2. **`passive dork` — Tạo Google Dork**
   ```powershell
   python -m recon_demo passive dork --domain example.com
   python -m recon_demo passive dork --domain example.com --part filetype=pdf
   ```

3. **`passive whois` — Tra cứu WHOIS**
   ```powershell
   python -m recon_demo passive whois --domain example.com --offline
   ```

4. **`passive dns` — Tra cứu DNS và kiểm tra SPF/DMARC**
   ```powershell
   python -m recon_demo passive dns --domain example.com --record A --offline
   python -m recon_demo passive dns --domain example.com --all --offline
   ```

5. **`passive rdns` — Tra cứu Reverse DNS**
   ```powershell
   python -m recon_demo passive rdns --ip 127.0.0.1
   ```

6. **`passive geoip` — Tra cứu IP Geolocation**
   ```powershell
   python -m recon_demo passive geoip --ip 192.0.2.10
   ```

7. **`passive archive` — Dựng URL Archive.org**
   ```powershell
   python -m recon_demo passive archive --domain example.com
   ```

8. **`passive harvest` — Thu thập OSINT với theHarvester**
   ```powershell
   python -m recon_demo passive harvest --domain example.com --source crtsh --limit 50 --offline
   ```

9. **`pipeline` — Chạy quy trình thụ động tự động**
   ```powershell
   python -m recon_demo pipeline --domain example.com --offline --format json --out reports/example.json
   ```
   Tùy chọn `--source`, `--limit`, `--ai-online`; `--source` và `--limit` được validate sớm dùng chung với `passive harvest`, nếu sai thì dừng ngay với mã thoát `1` (không ghi evidence).

10. **`active dns|traceroute|portscan` — Thu thập chủ động trong Lab**
    ```powershell
    python -m recon_demo active portscan --target 127.0.0.1 --ports 22,80,443 --authorized --token lab-secret-token
    python -m recon_demo active traceroute --target 127.0.0.1 --authorized
    python scripts/lab_dns_server.py
    python -m recon_demo active dns --domain localhost --type A --server 127.0.0.1 --authorized
    python -m recon_demo active dns --domain lab.local --type A --server 127.0.0.1 --authorized
    ```
    `scripts/lab_dns_server.py` là máy chủ DNS UDP tối thiểu trên `127.0.0.1:53` để demo `active dns` offline/localhost; `lab.local` cần được trỏ trong file `hosts` như mục 9.

11. **`email-header` — Phân tích tiêu đề `.eml` ngoại tuyến**
    ```powershell
    python -m recon_demo email-header --file samples/sample_email.eml
    ```

12. **`awareness plan` — Sinh kế hoạch nhận thức an toàn**
    ```powershell
    python -m recon_demo awareness plan --target example.com --out-dir reports/awareness
    ```

13. **`report` — Chuyển đổi báo cáo JSON sang HTML / Markdown / JSON**
    ```powershell
    python -m recon_demo report --input reports/example.json --format html --out reports/example.html
    ```
    Nhận cả full `ReconReport` lẫn JSON của một module đơn lẻ (qua `json_report.load_report_data()`); JSON/schema không hợp lệ được báo lỗi gọn với mã thoát `1`.

---

## 8. Chương 11 — Pipeline tự động & Phân tích AI

### Sơ đồ luồng xử lý (`orchestrator.run_pipeline`)

```text
[Domain đầu vào]
      |
      v
(1) ScopeGuard.require_passive  ---> [Ngoài scope / Sai định dạng -> Thoát 2 hoặc 1]
      |
      v
(2) dns_lookup.lookup_many      (A, AAAA, MX, NS, TXT, SOA, CNAME + _dmarc) [M02-Ch07-DNS]
      |
      v
(3) whois_lookup.lookup         (Registrar, Dates, NS, Status, DNSSEC)       [M02-Ch07-WHOIS]
      |
      v
(4) harvester.harvest           (Emails, Hosts, IPs, URLs - nguồn công khai) [M02-Ch11-Automation]
      |
      v
(5) reverse_dns.reverse         (Tối đa 20 IP thu được, có RateLimiter)      [M02-Ch07-DNS]
      |
      v
(6) ip_geolocation.lookup       (Chế độ offline từ sample_geoip.json)         [M02-Ch07-GeoIP]
      |
      v
(7) archive_org.build_urls      (Chỉ dựng URL Wayback + CDX)                  [M02-Ch04-Archive]
      |
      v
(8) dork.describe_dork          (Gợi ý site+filetype:pdf, site+inurl:admin)  [M02-Ch03-GoogleHacking]
      |
      v
(9) ai_analyzer.analyze_findings (Rule-based hoặc Online AI fallback)         [M02-Ch11-AI]
      |
      v
[ReconReport.finalize() -> summary + risk_notes + ai_analysis]
```

### Ý nghĩa và cách đọc tổng hợp
- Các bước (2)-(8) chạy **độc lập**: lỗi ở một bước được ghi vào `Finding.error` để không làm gián đoạn toàn bộ pipeline. Các module `active` tuyệt đối không nằm trong pipeline.
- Khối `summary` thống kê tổng số `findings`, phân loại theo `organization`/`network`/`system`, số IP/email/host thu được và số bước gặp lỗi.
- Khối `ai_analysis` trả về `mode` (`rule-based` hoặc `online`), `executive_summary`, danh sách `risk_items` kèm mức độ (`high`/`medium`/`low`/`info`), danh sách `countermeasures` ánh xạ CEHv13 Module 02, và `ai_prompt_template` chuẩn hóa.

---

## 9. Active Lab (Localhost & Mạng Lab `192.168.56.0/24`)

### Chuẩn bị môi trường Lab
1. **Trên máy cục bộ (`127.0.0.1`)**:
   - Mở một dịch vụ HTTP thử nghiệm trên loopback:
     ```powershell
     python -m http.server 8080 --bind 127.0.0.1
     ```
2. **Với máy ảo VirtualBox / VMware (`192.168.56.0/24`)**:
   - Cấu hình card mạng Host-Only có dải `192.168.56.0/24` (ví dụ VM mục tiêu tại `192.168.56.10`).
   - Nếu dùng tên miền `lab.local`, trỏ bản ghi trong file `hosts` của máy thực hành về `127.0.0.1` hoặc `192.168.56.10`.
   - Để thử `active dns` trên `localhost` không cần cài DNS server ngoài, chạy `python scripts/lab_dns_server.py` (UDP `127.0.0.1:53`, trả `A localhost -> 127.0.0.1` và `A lab.local -> 192.168.56.10`).
3. Đặt token ủy quyền:
   ```powershell
   $env:RECON_AUTH_TOKEN = "lab-secret-token"
   ```

### Lệnh thực thi và kết quả mẫu
```powershell
python -m recon_demo active portscan --target 127.0.0.1 --ports 22,80,443,8080 --authorized --format html --out reports/demo_active_portscan.html
python -m recon_demo active traceroute --target 127.0.0.1 --authorized
python -m recon_demo active dns --domain localhost --type A --server 127.0.0.1 --authorized --format html --out reports/demo_active_dns.html
```
- CLI luôn in cảnh báo `[!] AUTHORIZED LAB ONLY` ra `stderr`.
- Cổng `8080` khi bật `http.server` trả trạng thái `open`; tên dịch vụ phụ thuộc hệ điều hành (`http-alt` hoặc `unknown` tùy bảng service của OS). Cổng không lắng nghe trả `closed` hoặc `filtered`.
- Báo cáo HTML/Markdown/JSON xuất từ module active tự động gắn banner `AUTHORIZED LAB ONLY` (`has_active: true`).

---

## 10. Awareness (Social Engineering) và Email Header

### Phân tích Email Header (`email-header`)
- Đọc tệp `.eml` ngoại tuyến bằng `email.message_from_bytes(..., policy=email.policy.default)`.
- Chống path traversal bằng `Path.resolve()`: chỉ cho phép đọc tệp nằm trong thư mục làm việc hiện tại hoặc `samples/`.
- Phân loại `passive=True`, `category="system"`, không yêu cầu `--authorized`.
- Kiểm thử với `samples/sample_email.eml`:
  ```powershell
  python -m recon_demo email-header --file samples/sample_email.eml
  ```
  Kết quả trích xuất chuỗi 4 hop `Received`, `Authentication-Results`, và gắn cờ `From != Return-Path`, `Reply-To != From`, `SPF check did not pass (status=fail)`, `DKIM check did not pass (status=none)`, `DMARC check did not pass (status=fail)`.

### Kế hoạch nhận thức (`awareness plan`)
```powershell
python -m recon_demo awareness plan --target example.com --out-dir reports/awareness
```
Sinh 2 tệp phòng thủ:
- `simulation_plan.md`: kịch bản thảo luận tabletop, dấu hiệu nhận diện phishing/pretexting, quy trình báo cáo sự cố, checklist xác minh và danh mục hành vi bị cấm (tuyệt đối không tạo mẫu email lừa đảo hoàn chỉnh).
- `awareness_report.md`: tóm tắt kiểm soát phòng thủ (SPF/DKIM/DMARC, MFA FIDO2, xác minh ngoài băng tần).

---

## 11. Báo cáo (JSON / Markdown / HTML Dashboard)

Mọi định dạng đều sử dụng `finished_at` làm mốc `generated_at` cố định (không thay đổi khi kết xuất lại cùng một `ReconReport`).

- **JSON (`json_report.py`)**: Có `schema_version = 1`, `sort_keys=True`; `load_report(path)` nạp full `ReconReport`, `load_report_data(path)` nhận cả full report lẫn single-module JSON dict. Single-module có `"passive": false` tự đặt `has_active: true` và `authorization_banner: "AUTHORIZED LAB ONLY"`. Khi in ra stdout trên Windows, CLI tự chuyển UTF-8 nếu code page không hiển thị được tiếng Việt.
- **Markdown (`markdown_report.py`)**: Chứa bảng tổng hợp, chi tiết từng finding, `ai_analysis`, `risk_notes`, và tự động tính độ dài hàng rào backtick dài hơn mọi chuỗi backtick xuất hiện trong dữ liệu.
- **HTML Dashboard (`html_report.py`)**: Giao diện Dashboard tự chứa 100% offline dùng CSS custom properties inline (`--bg`, `--surface`, `--border`, `--text`, `--muted`, `--accent`, `--ok`, `--warn`, `--danger`), thẻ KPI Summary, badge `PASSIVE`/`ACTIVE`/`OFFLINE-SAMPLE`/`ERROR`, bảng cho WHOIS/DNS/Harvester/Port Scan, không JavaScript, không CDN ngoài và `html.escape` toàn bộ dữ liệu động.

Chuyển đổi giữa các định dạng:
```powershell
python -m recon_demo report --input reports/backup/pipeline_example.json --format md --out reports/example.md
python -m recon_demo report --input reports/backup/pipeline_example.json --format html --out reports/example.html
```

---

## 12. Kịch bản Demo & Bảng thời lượng

| STT | Kịch bản | Script (Windows / POSIX) | Thời lượng dự kiến | Kết quả đầu ra chính |
|---|---|---|---|---|
| 1 | Kiểm tra môi trường & Passive đơn lẻ | `scripts/demo_passive.ps1` / `.sh` | ~15 giây | Bảng `doctor` + các file `reports/demo_passive_*.md` |
| 2 | Pipeline tự động & AI Dashboard | `scripts/demo_pipeline.ps1` / `.sh` | ~15 giây | `reports/demo_pipeline.html` |
| 3 | Active Lab (HTTP 8080 + Port Scan + Tracert + DNS) | `scripts/demo_active_lab.ps1` / `.sh` | ~25 giây | `reports/demo_active_portscan.html`, `reports/demo_active_traceroute.html`, `reports/demo_active_dns.html` (đều có `AUTHORIZED LAB ONLY`) |
| 4 | Phân tích Email Header & Awareness | `scripts/demo_email_awareness.ps1` / `.sh` | ~5 giây | `reports/demo_email_header.json`, `reports/awareness/*.md` |
| 5 | Tạo bộ báo cáo dự phòng đầy đủ | `scripts/make_backup.ps1` / `.sh` | ~30 giây | Toàn bộ file dự phòng cho 4 kịch bản trong `reports/backup/` |

Mọi script đều hỗ trợ cờ `--no-pause` để chạy tự động không dừng chờ phím Enter.

---

## 13. Chạy kiểm thử (`pytest`)

Toàn bộ bộ kiểm thử hoạt động 100% offline nhờ dữ liệu `samples/` và `monkeypatch`:

```powershell
python -m pytest -q
```

Bao phủ 12 tệp kiểm thử (`tests/test_*.py`): kiểm soát phạm vi `ScopeGuard`, validator đầu vào, ghi log `recon.log`, WHOIS/DNS/Dork/Harvester, phân tích AI, tiêu đề email RFC 2047 & chặn path traversal, quét cổng TCP loopback thật, escape XSS/fencing báo cáo và mã thoát CLI.

---

## 14. Phương án dự phòng & Hướng dẫn chụp ảnh / quay video Slide

### Phương án dự phòng khi trình diễn trực tiếp gặp sự cố mạng/công cụ
1. Chạy trước `scripts\make_backup.ps1 --no-pause` (hoặc `./scripts/make_backup.sh --no-pause`) để tạo sẵn đầy đủ bộ kết quả cho cả 4 kịch bản demo tại `reports/backup/`:
   - Kịch bản Passive: `passive_whois.{json,md}`, `passive_dns.{json,md}`, `passive_archive.{json,md}`, `passive_harvest.{json,md}`
   - Kịch bản Pipeline: `pipeline_example.json`, `pipeline_example.md`, `pipeline_example.html`
   - Kịch bản Active Lab: `active_lab_portscan.{json,html}`, `active_lab_traceroute.{json,html}`, `active_lab_dns.{json,html}` (kèm nhãn `AUTHORIZED LAB ONLY`)
   - Kịch bản Email & Awareness: `email_header.{json,md}`, `awareness/simulation_plan.md`, `awareness/awareness_report.md`
2. Nếu mất mạng khi trình diễn, chuyển ngay sang cờ `--offline` trên các lệnh `passive`/`pipeline` hoặc mở trực tiếp tệp `reports/backup/pipeline_example.html` và `reports/backup/active_lab_portscan.html` bằng trình duyệt (hoạt động 100% offline).

### Quy ước đặt tên ảnh chụp màn hình cho Slide & Báo cáo
- `01_doctor.png`: Kết quả lệnh `python -m recon_demo doctor`
- `02_whois.png`: Kết quả `passive whois --domain example.com --offline`
- `03_dns_spf_dmarc.png`: Kết quả `passive dns --domain example.com --all --offline` (hiển thị `observations` SPF/DMARC)
- `04_dork_archive.png`: Kết quả `passive dork` (gồm ghi chú `deprecated`) và `passive archive`
- `05_harvester.png`: Kết quả `passive harvest --domain example.com --offline`
- `06_pipeline_cli.png`: Chạy `pipeline --domain example.com --offline` thành công và bị chặn `notinscope.org` (exit 2)
- `07_html_dashboard.png`: Giao diện `reports/backup/pipeline_example.html` mở trên trình duyệt
- `08_active_lab_guard.png`: Kiểm chứng chặn `example.com` / thiếu `--authorized` và kết quả `portscan 127.0.0.1` có `AUTHORIZED LAB ONLY`
- `09_email_awareness.png`: Kết quả `email-header --file samples/sample_email.eml` (cờ SPF fail) và `awareness plan`
- `10_pytest_pass.png`: Kết quả `pytest -q` đạt 100% pass

---

## 15. Xử lý sự cố (Troubleshooting)

| Thông báo / Hiện tượng | Nguyên nhân | Cách xử lý |
|---|---|---|
| `Scope or authorization denied: Target '...' is outside passive allowed_domains.` (exit 2) | Tên miền không nằm trong `passive.allowed_domains` của `config/scopes.yaml` | Dùng `example.com` / `lab.local` hoặc cập nhật `config/scopes.yaml` cho tên miền được phép |
| `Active recon requires --authorized flag.` (exit 2) | Gọi module `active` thiếu cờ `--authorized` | Bổ sung cờ `--authorized` khi chạy trong phạm vi lab |
| `RECON_AUTH_TOKEN environment variable is not set or empty.` (exit 2) | Chưa thiết lập biến môi trường `RECON_AUTH_TOKEN` | Chạy `$env:RECON_AUTH_TOKEN = "lab-secret-token"` (PowerShell) hoặc `export RECON_AUTH_TOKEN="lab-secret-token"` (bash) |
| `whois binary not installed and TCP/43 fallback failed... use --offline` | Máy chưa cài binary `whois` và fallback TCP/43 (qua `whois.iana.org` + referral) bị chặn. Lưu ý: fallback TCP/43 **chỉ được thử khi thiếu binary `whois`**; nếu binary có nhưng trả lỗi thì module báo lỗi luôn | Thêm cờ `--offline` hoặc cài gói `whois` |
| `Port range '...' exceeds maximum allowed ports (20).` (exit 1) | Số lượng cổng vượt quá `active.max_ports` | Thu hẹp dải cổng `<= 20` cổng |
| Tên dịch vụ cổng `8080` là `unknown` thay vì `http-alt` | `socket.getservbyport` đọc bảng dịch vụ của hệ điều hành; Windows có thể không ánh xạ `8080/tcp` | Đây là khác biệt theo OS, trạng thái `open` vẫn chính xác; không cần xử lý |
| `Error: Unsupported theHarvester source ...` hoặc `limit must be an integer...` (exit 1) | `pipeline` validate sớm `--source`/`--limit` dùng chung với `passive harvest` | Dùng nguồn trong whitelist (`crtsh`, `duckduckgo`, `rapiddns`, `hackertarget`, `otx`) và `1 <= limit <= 200` |
| `An Application Control policy has blocked this file` khi chạy `recon-demo.exe` | Chính sách Windows chặn file `.exe` trong `venv\Scripts\` | Dùng `.\venv\Scripts\python.exe -m recon_demo ...` |

---

## 16. Giới hạn đã biết

- **Phạm vi cố định**: Mặc định chỉ cho phép `example.com` và `lab.local` (passive) cùng `127.0.0.0/8`, `::1/128`, `192.168.56.0/24`, `lab.local`, `localhost` (active).
- **Giới hạn quét cổng**: Chỉ thực hiện TCP connect scan cho tối đa `20` cổng mỗi lần; không hỗ trợ UDP scan, SYN stealth scan hoặc khai thác lỗ hổng.
- **Độ trễ Windows Loopback RST**: Trên Windows, kết nối TCP tới cổng đóng trên `127.0.0.1` mất ~2 giây để nhận `ConnectionRefusedError`; nếu đặt `timeout` quá ngắn (`0.5s`), cổng đóng có thể được phân loại là `filtered`.
- **Reverse DNS khi offline**: Trong `pipeline --offline`, bước `reverse_dns` vẫn gọi `socket.gethostbyaddr` của hệ điều hành đối với IP thu thập được nên có thể phát sinh độ trễ tra cứu PTR ngắn nếu mạng cục bộ không phản hồi.
- **GeoIP & AI trực tuyến**: Yêu cầu cấu hình rõ `RECON_GEOIP_URL`, `RECON_AI_ENDPOINT` và `RECON_AI_API_KEY`; khi thiếu sẽ từ chối (GeoIP) hoặc fallback về `rule-based` (AI).

---

## 17. Biện pháp đối phó (Countermeasures) ánh xạ từ kết quả demo

| Phát hiện từ Demo (`recon-demo`) | Tham chiếu CEHv13 | Biện pháp đối phó khuyến nghị |
|---|---|---|
| Lộ thông tin tổ chức/email trong WHOIS, DNSSEC chưa ký (`unsigned`) | `M02-Ch07-WHOIS` | Bật dịch vụ WHOIS Privacy/Redaction, dùng email đại diện theo vai trò (`security@`), bật khóa chuyển tên miền (`clientTransferProhibited`) và kích hoạt DNSSEC. |
| Thiếu hoặc cấu hình lỏng SPF (`+all`/`~all`), thiếu DMARC (`p=none`) | `M02-Ch07-DNS`, `M02-Ch09-EmailHeader` | Thiết lập SPF `-all`, ký DKIM cho toàn bộ luồng gửi thư và nâng chính sách `_dmarc` lên `p=quarantine` hoặc `p=reject` kèm báo cáo `rua`. |
| Token xác thực SaaS tồn đọng trong bản ghi DNS TXT | `M02-Ch07-DNS` | Rà soát định kỳ và gỡ bỏ các bản ghi TXT xác thực tên miền cũ sau khi hoàn tất cấu hình dịch vụ. |
| Lộ địa chỉ email nhân viên và subdomain nội bộ qua OSINT (`theHarvester`) | `M02-Ch11-Automation` | Áp dụng MFA chống phishing (FIDO2/WebAuthn), rà soát bề mặt tấn công định kỳ và thu hồi các subdomain không còn sử dụng. |
| Tài liệu nhạy cảm hoặc trang quản trị bị lập chỉ mục (`Google Dork`) và lưu trữ lịch sử (`Archive.org`) | `M02-Ch03-GoogleHacking`, `M02-Ch04-Archive` | Chặn truy cập trang quản trị từ Internet (VPN/IP allowlist), rà soát `robots.txt`/header `X-Robots-Tag`, không lưu trữ tệp cấu hình/sao lưu trong thư mục web công khai. |
| Dịch vụ/cổng không cần thiết mở trên máy chủ lab (`port_scan`) | `M02-Ch07-PortScan` | Đóng các cổng không sử dụng, cấu hình tường lửa theo nguyên tắc từ chối mặc định (default-deny) và giám sát quét cổng qua IDS/IPS. |
| Nguy cơ giả mạo danh tính và phishing nhắm vào nhân sự | `M02-Ch10-Awareness` | Tổ chức diễn tập tabletop định kỳ, yêu cầu xác minh ngoài băng tần cho yêu cầu tài chính/quyền truy cập và cung cấp nút báo cáo email đáng ngờ một chạm. |

---

## 18. Bảng đối chiếu 10 Learning Objectives — CEHv13 Module 02

| # | Learning Objective | Phần cài đặt thực hành trong dự án | Phần lý thuyết / minh họa bổ sung | Mức độ |
|---|---|---|---|---|
| 01 | Footprinting Concepts (Passive vs Active) | `core/scope_guard.py` tách `require_passive`/`require_active`, `--authorized` + `RECON_AUTH_TOKEN` (`hmac.compare_digest`), nhãn `PASSIVE`/`ACTIVE`/`OFFLINE-SAMPLE` trong báo cáo | Giải thích vì sao WHOIS/DNS truy vấn trung gian là passive, còn portscan/traceroute/active DNS là active | Đầy đủ |
| 02 | Search Engines (Google Dorks/GHDB, Shodan, IoT/FTP) | `passive/dork.py` sinh/validate Google Dork, đánh dấu toán tử deprecated (`cache`, `related`, `info`, `link`); `reports/backup/pipeline_example.*` có dork mẫu | GHDB, Shodan/FatBoy/IoT search, tìm kiếm FTP ẩn và lọc kết quả: trình bày ở mức lý thuyết/minh họa trong báo cáo, không gọi API hay quét Internet | Một phần (thực hành Dork + lý thuyết còn lại) |
| 03 | Internet Research Services (Subdomains, Archive, OS Fingerprinting, People/Job, Dark Web) | `passive/archive_org.py` dựng URL Wayback/CDX; `harvester.py` thu subdomain/host/email/IP/URL; `passive/dns_lookup.py` lấy A/AAAA/MX/NS/TXT/SOA/CNAME | OS Fingerprinting (TTL, TCP/IP stack, banner), tìm kiếm People/Job, Dark Web/Onion research: lý thuyết và biện pháp phòng thủ, không thực thi | Một phần |
| 04 | Social Networking Sites (LinkedIn, Harvester, Username/Email OSINT) | `passive/harvester.py` wrapper `theHarvester` với whitelist nguồn công khai (`crtsh`, `duckduckgo`, `rapiddns`, `hackertarget`, `otx`) và chế độ offline sample | LinkedIn/OSINT nhân sự, username enumeration (Sherlock-style), email verification (Hunter/Holehe-style): minh họa lý thuyết, không thu thập dữ liệu cá nhân thật | Một phần |
| 05 | Whois Footprinting & IP Geolocation | `passive/whois_lookup.py` (CLI `whois`, TCP/43 + referral, parse đầy đủ, offline sample), `passive/ip_geolocation.py` (offline sample + `RECON_GEOIP_URL`, IPv4/IPv6) | Giải thích WHOIS redaction, DNSSEC và giới hạn độ chính xác GeoIP | Đầy đủ |
| 06 | DNS Footprinting & Reverse DNS | `passive/dns_lookup.py` (dig/nslookup/socket, whitelist record, SPF/DMARC observations), `passive/reverse_dns.py`, `active/dns_active.py` + `reports/backup/active_lab_dns.*` với `scripts/lab_dns_server.py` | Quy trình phân tích zone/NS, AXFR và phòng thủ DNSSEC chỉ trình bày lý thuyết (không thực hiện zone transfer trái phép) | Đầy đủ |
| 07 | Network (Traceroute) & Email Footprinting (Header analysis) | `active/traceroute.py` (tracert/traceroute + parse hop/RTT), `active/port_scan.py` (TCP connect giới hạn 20 cổng), `active/email_header.py` (Received chain, SPF/DKIM/DMARC, flag giả mạo, chặn path traversal) | Cách đọc hop/RTT và chuỗi `Received` để truy vết nguồn gửi | Đầy đủ |
| 08 | Social Engineering Footprinting | `awareness/se_plan.py` sinh `simulation_plan.md` và `awareness_report.md` (tabletop, dấu hiệu phishing/pretexting, quy trình báo cáo sự cố) | Kỹ thuật pretexting/phishing reconnaissance ở mức nhận diện phòng thủ | **Awareness Only**: không soạn/gửi email lừa đảo, không thu thập thông tin nhân sự, không quét mục tiêu trái phép |
| 09 | Automate Footprinting using Advanced Tools & AI | `orchestrator.run_pipeline()` (pipeline 9 bước, 11 findings mặc định), `ai_analyzer.py` (rule-based risk/countermeasures/prompt + online AI fallback), wrapper `dig`/`whois`/`nslookup`/`tracert`/`theHarvester`, xuất JSON/MD/HTML offline | Mô tả luồng dữ liệu, cách đọc `ai_analysis`, giới hạn chế độ online cần `RECON_AI_ENDPOINT`/`RECON_AI_API_KEY` | Đầy đủ |
| 10 | Footprinting Countermeasures | `ai_analyzer.py` + bảng mục 17 ánh xạ từng phát hiện sang biện pháp (WHOIS privacy, SPF `-all`/DKIM/DMARC `p=reject`, DNSSEC, MFA FIDO2, rà soát subdomain/TXT token) | Checklist phòng thủ trong `reports/backup/awareness/awareness_report.md` | Đầy đủ |
