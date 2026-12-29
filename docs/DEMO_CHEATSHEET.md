# DEMO CHEATSHEET — `recon-demo` (CEHv13 Module 02)

Tài liệu tóm tắt 1 trang phục vụ demo trực tiếp và bảo vệ thuyết trình cấp độ Đại học.

---

## 1. Checklist 2 phút trước khi lên bục thuyết trình

1. Mở PowerShell tại thư mục gốc dự án `Module_2\`.
2. Kiểm tra Python venv và nạp biến môi trường Active Lab:
   ```powershell
   $Py = ".\venv\Scripts\python.exe"
   $env:RECON_AUTH_TOKEN = "lab-secret-token"
   & $Py -m recon_demo doctor
   ```
3. Kiểm tra nhanh cổng dùng cho Active Lab (phòng trường hợp Docker/WSL/app khác chiếm cổng `53` hoặc `8080`):
   ```powershell
   Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue
   Get-NetTCPConnection -LocalPort 8080 -ErrorAction SilentlyContinue
   ```
4. Chuẩn bị sẵn 2 tab trình duyệt mở **dự phòng** (hoạt động 100% offline):
   - `reports\backup\pipeline_example.html`
   - `reports\backup\active_lab_portscan.html`
   - `reports\backup\active_lab_dns.html`
5. Tăng cỡ chữ terminal lên `16–18pt` để hàng ghế cuối đọc rõ kết quả.

---

## 2. Kịch bản thuyết trình Demo trực tiếp (5–7 phút)

### Phần 1 — Giới thiệu & Kiểm tra môi trường (~45 giây)
- **Lệnh chạy:**
  ```powershell
  & $Py -m recon_demo doctor
  ```
- **Lời nói gợi ý:**
  > *"Em xin trình bày công cụ CLI `recon-demo` mô phỏng quy trình thu thập thông tin (Footprinting & Reconnaissance) theo **CEHv13 Module 02**. Lệnh `doctor` tự động kiểm tra các công cụ hệ thống như `dig`, `whois`, `nslookup`, `tracert`, biến môi trường `RECON_AUTH_TOKEN`, cấu hình phạm vi `scopes.yaml` và bộ dữ liệu mẫu `samples/*` để đảm bảo có thể chạy offline 100% an toàn."*
- **Điểm nhấn trên màn hình:** `scopes.yaml OK`, `samples/* OK`, `nslookup OK`, `traceroute/tracert OK`.

### Phần 2 — Kiểm soát Phạm vi & Đạo đức An ninh mạng (~1 phút)
- **Lệnh chạy:**
  ```powershell
  & $Py -m recon_demo pipeline --domain google.com --offline
  & $Py -m recon_demo passive rdns --ip 8.8.8.8
  & $Py -m recon_demo active portscan --target 127.0.0.1 --ports 80
  & $Py -m recon_demo active portscan --target 127.0.0.1 --ports 1-100 --authorized
  ```
- **Lời nói gợi ý:**
  > *"Điểm khác biệt cốt lõi của công cụ học thuật là **Safety-by-Design**. Hệ thống `ScopeGuard` chặn ngay mọi tên miền hoặc IP ngoài phạm vi (`google.com`, `8.8.8.8`) với mã thoát `2`. Với thu thập chủ động (Active Recon), bắt buộc phải có **2 lớp xác thực**: cờ `--authorized` và token bí mật `RECON_AUTH_TOKEN` so sánh hằng thời gian bằng `hmac.compare_digest`. Ngoài ra, công cụ giới hạn quét tối đa 20 cổng để tránh bị lạm dụng như công cụ quét diện rộng."*
- **Điểm nhấn trên màn hình:** Exit code `2` (bị chặn phạm vi/ủy quyền), exit code `1` (vượt `max_ports = 20`).

### Phần 3 — Passive Recon & Pipeline tự động + AI Analysis (~2 phút)
- **Lệnh chạy:**
  ```powershell
  & $Py -m recon_demo passive dns --domain example.com --record TXT
  & $Py -m recon_demo passive whois --domain example.com --offline --format md
  & $Py -m recon_demo passive dns --domain example.com --all --offline --format md
  & $Py -m recon_demo passive dork --domain example.com
  & $Py -m recon_demo pipeline --domain example.com --offline --format json --out reports/demo_pipeline.json
  & $Py -m recon_demo report --input reports/demo_pipeline.json --format html --out reports/demo_pipeline.html
  Start-Process reports/demo_pipeline.html
  ```
- **Lời nói gợi ý:**
  > *"Ở chế độ Passive, nhóm truy vấn DNS/WHOIS trung gian mà không gửi gói tin thăm dò dịch vụ tới máy chủ mục tiêu. Kể cả khi chạy online trên Windows, parser đã xử lý đúng định dạng `nslookup -type=TXT` nhiều dòng để đọc chính xác `v=spf1 -all`. Sau đó `pipeline` điều phối 9 bước tự động, lưu chứng cứ kèm băm `SHA-256`, gọi bộ phân tích `ai_analyzer` để xuất rủi ro kèm biện pháp phòng thủ, và kết xuất Dashboard HTML offline không dùng JavaScript hay CDN ngoài."*
- **Điểm nhấn trên màn hình:**
  - KPI **`Step Errors: 0`** (xanh lá).
  - Các nhãn `PASSIVE`, `OFFLINE-SAMPLE`.
  - Mục **Phân tích AI & Countermeasures** và **AI Prompt Template**.

### Phần 4 — Active Recon trong Phòng Lab cục bộ (~1.5 phút)
- **Lệnh chạy:**
  ```powershell
  powershell -ExecutionPolicy Bypass -File scripts\demo_active_lab.ps1 --no-pause
  Start-Process reports/demo_active_portscan.html
  Start-Process reports/demo_active_dns.html
  ```
- **Lời nói gợi ý:**
  > *"Với Active Recon, script tự bật một HTTP server thử nghiệm tại `127.0.0.1:8080` và một máy chủ DNS UDP tối thiểu tại `127.0.0.1:53` (`lab_dns_server.py`). Công cụ thực hiện TCP connect scan có giới hạn, traceroute và truy vấn DNS trực tiếp. Mọi đầu ra Active đều tự động gắn banner đỏ **`AUTHORIZED LAB ONLY`** cả trên terminal, JSON, Markdown lẫn HTML Dashboard."*
- **Điểm nhấn trên màn hình:** Banner đỏ `AUTHORIZED LAB ONLY`, cổng `8080` trạng thái `open`, `dns_active` mang badge `ACTIVE` và `network`.

### Phần 5 — Email Header Forensics, Awareness Only & Countermeasures (~1 phút)
- **Lệnh chạy:**
  ```powershell
  & $Py -m recon_demo email-header --file samples/sample_email.eml
  & $Py -m recon_demo awareness plan --target example.com --out-dir reports/awareness
  Get-Content reports/awareness/simulation_plan.md -TotalCount 35
  ```
- **Lời nói gợi ý:**
  > *"Cuối cùng, mô-đun phân tích tiêu đề `.eml` ngoại tuyến đọc chuỗi 4 hop `Received`, xác thực SPF/DKIM/DMARC và tự động phát hiện bất thường giả mạo (`From != Return-Path`, `SPF fail`, `DMARC fail`). Với Social Engineering, nhóm tuân thủ nguyên tắc **Awareness Only**: chỉ sinh kế hoạch diễn tập tabletop và checklist phòng thủ, tuyệt đối không tạo mẫu email lừa đảo thật."*

---

## 3. Bộ câu lệnh Test nhanh toàn diện

```powershell
# 1. Chạy toàn bộ unit tests (offline 100%)
.\venv\Scripts\python.exe -m pytest -v

# 2. Chạy cả 4 kịch bản demo tự động
$env:RECON_AUTH_TOKEN = "lab-secret-token"
powershell -ExecutionPolicy Bypass -File scripts\demo_passive.ps1 --no-pause
powershell -ExecutionPolicy Bypass -File scripts\demo_pipeline.ps1 --no-pause
powershell -ExecutionPolicy Bypass -File scripts\demo_active_lab.ps1 --no-pause
powershell -ExecutionPolicy Bypass -File scripts\demo_email_awareness.ps1 --no-pause

# 3. Tạo lại bộ báo cáo dự phòng
powershell -ExecutionPolicy Bypass -File scripts\make_backup.ps1 --no-pause

# 4. Kiểm tra các tình huống biên & bảo mật (Negative Tests)
.\venv\Scripts\python.exe -m recon_demo pipeline --domain google.com --offline          # Expect exit 2
.\venv\Scripts\python.exe -m recon_demo passive rdns --ip 8.8.8.8                      # Expect exit 2
.\venv\Scripts\python.exe -m recon_demo passive geoip --ip 8.8.8.8                     # Expect exit 2
.\venv\Scripts\python.exe -m recon_demo passive dns --domain example.com --record=-h   # Expect exit 1
.\venv\Scripts\python.exe -m recon_demo active portscan --target 127.0.0.1 --ports 80  # Expect exit 2
.\venv\Scripts\python.exe -m recon_demo active portscan --target example.com --ports 80 --authorized # Expect exit 2
.\venv\Scripts\python.exe -m recon_demo active portscan --target 127.0.0.1 --ports 1-100 --authorized # Expect exit 1
.\venv\Scripts\python.exe -m recon_demo passive whois --domain lab.local --offline     # Expect available: false
.\venv\Scripts\python.exe -m recon_demo passive dns --domain example.com --record TXT  # Expect v=spf1 -all (online)

# 5. Xác minh tính toàn vẹn SHA-256 của file evidence bất kỳ
Get-ChildItem reports\evidence\*.txt | Select-Object -First 1 | Get-Content -TotalCount 3
```

---

## 4. Top 8 câu hỏi phản biện giảng viên hay hỏi & Gợi ý trả lời

1. **Tại sao WHOIS và DNS lại xếp vào Passive Recon?**
   - Vì truy vấn gửi tới cơ sở dữ liệu registrar (`whois.iana.org`) và DNS resolver trung gian/cache, không thiết lập kết nối TCP/UDP trực tiếp tới dịch vụ/cổng trên máy chủ mục tiêu. Chỉ khi truy vấn trực tiếp vào DNS server nội bộ của mục tiêu (`active dns`) mới tính là Active.
2. **Làm sao chống Command Injection và Flag Injection khi bọc `nslookup`, `whois`, `dig`, `tracert`?**
   - Tất cả đi qua `core/safe_exec.py` với `shell=False` và mảng `argv`, chèn `--` khi binary hỗ trợ, kiểm tra hostname theo RFC 1123 (cấm bắt đầu bằng `-` hoặc `/`), kiểm tra loại bản ghi DNS theo allowlist và chặn ký tự `\x00`.
3. **Làm sao tránh DNS Rebinding / vượt rào CIDR khi chạy Active Recon bằng domain?**
   - `ScopeGuard.require_active()` phân giải tất cả địa chỉ `A`/`AAAA` qua `socket.getaddrinfo`, xác minh **mọi** IP đều nằm trong `active.allowed_cidrs`, rồi trả về IP đã kiểm chứng (`verified_ip`) để module active kết nối trực tiếp tới IP đó thay vì phân giải lại lần hai.
4. **Vì sao dùng `hmac.compare_digest` khi kiểm tra `RECON_AUTH_TOKEN`?**
   - Để so sánh chuỗi hằng thời gian (constant-time comparison), giảm nguy cơ tấn công timing side-channel.
5. **Tại sao báo cáo HTML không dùng JavaScript hay thư viện CSS từ CDN?**
   - Để đảm bảo chạy được 100% offline trong phòng lab cô lập, loại bỏ rủi ro chuỗi cung ứng bên thứ ba, và kết hợp `html.escape()` để chặn triệt để XSS khi dữ liệu thu thập từ bên ngoài chứa `<script>`.
6. **Chứng cứ thu thập được bảo đảm toàn vẹn bằng cách nào?**
   - `core/evidence.py` ghi file vào `reports/evidence/` với dòng đầu tiên là `# SHA-256: <digest>` tính trên nội dung UTF-8 của bằng chứng, có hàm `verify_evidence()` kiểm chứng lại bất kỳ lúc nào.
7. **Vì sao trên Windows một số cổng đóng (`22`, `80`, `443`) đôi khi hiển thị `filtered` khi `timeout=0.5s`?**
   - Windows loopback TCP thường mất ~2 giây mới trả gói `RST` (`ConnectionRefusedError`). Với timeout ngắn `0.5s`, kết nối hết hạn trước khi nhận `RST` nên được phân loại thận trọng là `filtered`, còn cổng đang lắng nghe (`8080`) phản hồi ngay lập tức nên luôn chính xác là `open`.
8. **Nếu mạng hội trường bị mất hoặc không có `dig`/`whois`/`theHarvester` thì xử lý thế nào?**
   - Chuyển sang cờ `--offline` (dùng dữ liệu chuẩn RFC 5737 / RFC 3849 trong `samples/`), hoặc mở trực tiếp các báo cáo HTML tự chứa trong `reports/backup/`. Toàn bộ 90+ unit tests cũng chạy offline 100%.
