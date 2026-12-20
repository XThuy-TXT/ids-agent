# Bảng đáp án tấn công

## Thông tin môi trường kiểm thử

- Múi giờ: Việt Nam (UTC+7)
- Môi trường mạng: VirtualBox, chế độ Host-only
- Máy tấn công (nguồn): Kali Linux — IP 192.168.56.102
- Máy mục tiêu (đích): Ubuntu Server — IP 192.168.56.101
- Hệ thống phát hiện: Suricata 8.0.8 (ET Open ruleset)
- Dịch vụ đồng bộ thời gian: Chrony

## Kiểm thử 1: Quét cổng và nhận diện dịch vụ (Nmap) – Tuần 1

Ngày thực hiện: 03/12/2026. Công cụ: Nmap 7.99.

| Giờ bắt đầu | Giờ kết thúc | Công cụ | IP nguồn | IP đích | Loại |
|---|---|---|---|---|---|
| 17:36:32 | 17:38:58 | Nmap | 192.168.56.102 | 192.168.56.101 | Quét cổng và nhận diện dịch vụ |

**Ghi chú bổ sung (giải đáp câu hỏi của TV2 — sự cố 7):** trước lượt quét chính thức, có chạy một lượt Nmap dò OS/host
sơ bộ lúc 17:19:14–17:19:24 (chưa ghi vào bảng vì lúc đó chưa coi là "kiểm thử chính thức"). Lượt này sinh 2 cảnh báo
("SURICATA ICMPv4 unknown code", "SURICATA TCP wscale over maximum") — khớp với sự cố 7 trong `incidents_lab.json`.
Mốc giờ kiểm thử chính thức dùng trong bảng tổng hợp vẫn là 17:36:32 trở đi.

### Kết quả kiểm thử

Tổng số cảnh báo ET SCAN: 20 (8 loại quy tắc), lưu trong fast.log/eve.json. Mẫu xuất ra eve_sample.json: 40 cảnh báo, chương trình Python phân tích thành công toàn bộ.

### Kết luận

Suricata phát hiện thành công hoạt động quét mạng; IP nguồn/đích và thời gian cảnh báo khớp với phiên kiểm thử thực tế.

## Kiểm thử 2: Lưu lượng bình thường qua SSH – Tuần 2

Ngày thực hiện: 10/12/2026 (UTC+7).

| Giờ bắt đầu | Giờ kết thúc | Lệnh | IP nguồn | IP đích | Loại |
|---|---|---|---|---|---|
| 08:51:58 | 08:55:38 | ssh tv1@192.168.56.101 | 192.168.56.102 | 192.168.56.101 | Benign |

### Kết quả kiểm thử

Đăng nhập SSH bằng mật khẩu hợp lệ thành công (1 lần hết thời gian chờ xác thực lúc 08:54:18, đăng nhập thành công lúc 08:54:57); thực hiện các lệnh whoami, pwd, ls, uptime. Suricata chỉ ghi 1 cảnh báo (LOCAL TEST ICMP), không có cảnh báo tấn công SSH nào — không phát sinh false positive.

## Kiểm thử 3: Web Benign qua Nginx/Docker – Tuần 2

Ngày thực hiện: 10/12/2026 (UTC+7).

| Giờ bắt đầu | Giờ kết thúc | Lệnh | IP nguồn | IP đích | Loại |
|---|---|---|---|---|---|
| 16:13:33 | 16:14:12 | curl -I http://192.168.56.101:8080 | 192.168.56.102 | 192.168.56.101 | Benign |

### Kết quả kiểm thử

Web server Nginx 1.31.11 (Docker), phản hồi HTTP 200 OK. 2 cảnh báo: LOCAL TEST ICMP (SID 1000001, nền) và ET HUNTING curl User-Agent to Dotted Quad (SID 2034567) — dùng làm mẫu đánh giá False Positive.

*Ghi chú: bài test dùng Nginx/Docker (cổng 8080), khác nền tảng với các bài tấn công Web khác (Apache/DVWA, cổng 80). Kiểm thử 7 (Benign qua DVWA) dùng cùng nền tảng với các bài tấn công nên được ưu tiên làm mẫu benign chính khi viết báo cáo.*

### Đồng bộ thời gian (ghi nhận tại thời điểm 10/12/2026)

Ubuntu dùng Chrony, đã đồng bộ với Kali, múi giờ hiển thị Asia/Ho_Chi_Minh (UTC+7). Nhật ký thu thập trước khi đồng bộ có thể sai lệch thời gian — giữ nguyên timestamp gốc để bảo toàn dữ liệu thực nghiệm.

**Cập nhật 17/12/2026**: trước kiểm thử SSH Brute Force, phát hiện đồng hồ Ubuntu lệch ~11 tiếng do lệnh `timedatectl set-ntp false` vô tình tắt hẳn Chrony (hệ thống dùng Chrony, không phải systemd-timesyncd). Đã khắc phục bằng `systemctl enable --now chrony`, xác nhận qua `chronyc tracking` (Leap status: Normal). Các mốc giờ từ 18:51 trở đi (SSH Brute Force, DoS, SQL Injection, Benign DVWA) đáng tin cậy.

## Kiểm thử 4: SSH Brute Force (Hydra) – Tuần 2

Ngày thực hiện: 17/12/2026 (UTC+7).

| Giờ bắt đầu | Giờ kết thúc | Lệnh | IP nguồn | IP đích | Loại |
|---|---|---|---|---|---|
| 18:51:35 | 18:51:36 | hydra -l testuser -P ~/pass_list.txt -t 4 ssh://192.168.56.101 | 192.168.56.102 | 192.168.56.101 | Brute Force SSH |

**Ghi chú bổ sung (giải đáp câu hỏi của TV2 — sự cố 18):** trước khi phát hiện lỗi lệch đồng hồ ~11 tiếng, nhóm đã
chạy thử Hydra một lần, bị ghi log sai giờ lúc 07:24:56 (thay vì giờ thật gần 18:51) — khớp với sự cố 18 trong
`incidents_lab.json` (3 cảnh báo LibSSH BruteForce/SSH Scan, cổng 22). Mốc giờ 07:24:56 không đáng tin cậy, không
dùng để đối chiếu; mốc chính thức dùng trong bảng tổng hợp là 18:51:35–18:51:36 (sau khi đã đồng bộ lại đồng hồ).

### Kết quả kiểm thử

Hydra v9.7, 4 luồng, 16 mật khẩu × 1 tài khoản (testuser) — tìm đúng `12345` (1/1). Suricata ghi 3 cảnh báo trùng thời điểm: ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack (SID 2006546, khớp đúng hành vi), ET SCAN Potential SSH Scan (SID 2001219), ET SCAN Potential SSH Scan OUTBOUND (SID 2003068 — tên luật có "OUTBOUND" nhưng direction vẫn ghi to_server, cần lưu ý khi đối chiếu).

### Kết luận

Suricata phát hiện thành công đợt SSH Brute Force bằng Hydra.

## Kiểm thử 5: DoS (SYN Flood) – Tuần 2

Ngày thực hiện: 17/12/2026 (UTC+7). Công cụ: hping3 (-S --flood -p 80), nhắm cổng 80 (Apache/DVWA), Kali (192.168.56.102) → Ubuntu (192.168.56.101).

### Lần 1 – Bộ luật mặc định (ET Open)

Không có luật "DoS"/"Flood" nào bắn ra. Suricata ghi ~170.000 cảnh báo bất thường giao thức (STREAM anomaly) trong vài chục giây: "SYN resend different seq" (88.558 lần), "SYNACK resend with different ack" (81.170 lần). Bộ luật mặc định không có luật ngưỡng để phát hiện SYN flood tường minh; khối lượng cảnh báo bất thường khổng lồ là tín hiệu gián tiếp duy nhất.

### Lần 2 – Sau khi thêm luật riêng (local.rules)

```
alert tcp any any -> $HOME_NET any (msg:"LOCAL DOS Possible SYN flood"; flow:to_server; flags:S; threshold: type both, track by_dst, count 200, seconds 5; classtype:attempted-dos; sid:9000001; rev:1;)
```

| Giờ bắt đầu | Giờ kết thúc | Lệnh | IP nguồn | IP đích | Loại |
|---|---|---|---|---|---|
| 22:13:02 | 22:13:18 | sudo timeout 15 hping3 -S --flood -p 80 192.168.56.101 | 192.168.56.102 | 192.168.56.101 | DoS – SYN Flood |

Luật "LOCAL DOS Possible SYN flood" (sid 9000001) bắn thành công 4 lần cách đều ~5 giây (22:13:02, 22:13:07, 22:13:12, 22:13:18) — đúng ngưỡng cấu hình (200 gói SYN/5 giây).

### Kết luận

Luật ngưỡng (threshold) cho cảnh báo tường minh, chính xác về thời điểm/tần suất, thay vì chỉ dựa vào khối lượng cảnh báo bất thường chung chung.

## Kiểm thử 6: SQL Injection – Tuần 2

Ngày thực hiện: 17/12/2026 (UTC+7). Qua trình duyệt Kali, đăng nhập DVWA (Security: Low), mục SQL Injection.

| Giờ | Payload | IP nguồn | IP đích | Loại |
|---|---|---|---|---|
| ~22:30 | 1' OR '1'='1 | 192.168.56.102 | 192.168.56.101 | SQL Injection (boolean-based) |
| 22:31:25 | 1' UNION SELECT user,password FROM users-- - | 192.168.56.102 | 192.168.56.101 | SQL Injection (UNION-based) |

### Kết quả kiểm thử

Boolean-based: khai thác thành công (trả về nhiều dòng) nhưng Suricata KHÔNG ghi nhận cảnh báo. UNION-based: DVWA hiển thị tên người dùng + mật khẩu băm của bảng users, xác nhận khai thác thành công; Suricata phát hiện bằng "ET WEB_SERVER SELECT USER SQL Injection Attempt in URI" (SID 2010963, HTTP 200, 1511 byte), luật này mang sẵn metadata MITRE ATT&CK TA0001/T1190 — agent đọc trực tiếp không cần tự tra cứu.

### Kết luận

Suricata chỉ phát hiện biến thể chứa từ khóa đặc trưng (UNION SELECT, tên bảng "users"), không phát hiện boolean-based dù khai thác vẫn thành công — minh chứng hạn chế của signature-based detection giữa các biến thể cùng kỹ thuật.

## Kiểm thử 7: Benign qua DVWA – Tuần 2

Ngày thực hiện: 17/12/2026 (UTC+7). Duyệt các trang DVWA (trang chủ, Instructions, About...) bằng trình duyệt Kali, không khai thác.

| Giờ bắt đầu | Giờ kết thúc | Hoạt động | IP nguồn | IP đích | Loại |
|---|---|---|---|---|---|
| 22:08:43 | 22:25:35 | Duyệt các trang DVWA bình thường | 192.168.56.102 | 192.168.56.101 | Benign |

### Kết quả kiểm thử

~17 phút duyệt bình thường trên cùng nền tảng Apache/DVWA dùng cho các bài tấn công khác (khác Kiểm thử 3 — Nginx/Docker, cổng khác). 0 cảnh báo tấn công trong khung giờ này.

### Kết luận

Không phát sinh false positive khi duyệt DVWA bình thường trên cùng nền tảng tấn công — đáng tin cậy hơn Kiểm thử 3 để làm mẫu baseline benign.

## Kiểm thử 8: Quét cổng đa dạng (Nmap) – Tuần 3

Ngày thực hiện: 19/12/2026 (UTC+7). Mục tiêu: so sánh khả năng phát hiện với các kỹ thuật/tốc độ quét khác nhau, Kali (192.168.56.102) → Ubuntu (192.168.56.101).

| # | Giờ bắt đầu | Giờ kết thúc | Lệnh | Phát hiện |
|---|---|---|---|---|
| 1 | 01:11:05 | 01:11:36 | `sudo nmap -sS -T4 -p 1-1000 192.168.56.101` | Có (gián tiếp, qua luật DoS) |
| 2 | 01:11:58 | 01:12:13 | `sudo nmap -sT -T4 -p 1-1000 192.168.56.101` | Có (gián tiếp, qua luật DoS) |
| 3 | 01:12:22 | 01:12:40 | `sudo nmap -sV -T4 -p 1-1000 192.168.56.101` | Có (luật DoS + ET SCAN Nmap User-Agent) |
| 4 | 01:12:46 | 01:13:39 | `sudo nmap -sV -T4 -p 22,80,443,3306 192.168.56.101` | Có (ET SCAN: SSH Scan, mySQL, Nmap User-Agent) |
| 5 | 01:13:39 | ~01:13:42 | `sudo nmap -sS -T2 -p 22,80,443 192.168.56.101` | Không |
| 6 | 01:17:39 | 01:19:00 | `sudo nmap -sU --top-ports 20 192.168.56.101` | Không |
| 7 | 01:20:04 | 01:21:45 | `sudo nmap -sS -p- 192.168.56.101` (65535 cổng) | Không |

### Kết quả kiểm thử

Lượt 1–3 (`-T4`, 1000 cổng) kích hoạt nhầm luật DoS tự viết (sid 9000001) lúc 01:11:29, 01:12:07, 01:12:28 — luật chỉ đếm số gói SYN theo IP đích (`track by_dst`), không phân biệt quét nhiều cổng với flood 1 cổng. Lượt 3–4 (`-sV`) còn bị bắt bởi "ET SCAN Nmap Scripting Engine User-Agent"; lượt 4 thêm "ET SCAN Suspicious inbound to mySQL port 3306" và "ET SCAN Potential SSH Scan" (luật gắn cứng theo cổng dịch vụ cụ thể). Lượt 5 (`-T2` chậm), 6 (UDP), 7 (full 65535 cổng, tốc độ mặc định) — không bị phát hiện bởi bất kỳ luật nào.

### Kết luận

ET Open không có cơ chế phát hiện quét cổng rate-based tổng quát; các luật "SCAN" chỉ phản ứng với dấu hiệu cụ thể (User-Agent Nmap, cổng dịch vụ nhạy cảm liệt kê sẵn). Luật DoS tự viết vô tình lẫn với port_scan do thiếu điều kiện đếm số cổng đích khác nhau — cần bổ sung ở bước "thử ngưỡng" (Ngày 5). Quét chậm và quét toàn dải cổng đều né được cả 2 cơ chế — hạn chế rõ của IDS dựa ngưỡng/chữ ký trước kẻ tấn công kiên nhẫn.

## Kiểm thử 9: Brute Force SSH (Hydra) – đa dạng tham số – Tuần 3

Ngày thực hiện: 19/12/2026 (UTC+7). Mục tiêu: kiểm tra phát hiện với tham số khác nhau (luồng, tài khoản, wordlist). Công cụ: Hydra v9.7. Tài khoản hợp lệ `testuser`/`12345`.

| # | Tham số | Lệnh | Thời gian | Kết quả Hydra |
|---|---|---|---|---|
| 1 | 1 luồng, wordlist nhỏ (16 mật khẩu) | `hydra -l testuser -P pass_list.txt -t 1 ssh://192.168.56.101` | 01:40:12–01:40:36 | Tìm đúng `12345` |
| 2 | 16 luồng, wordlist nhỏ | `hydra -l testuser -P pass_list.txt -t 16 ssh://192.168.56.101` | 01:41:42–01:41:50 | Tìm đúng `12345`; 2/16 kết nối bị server reset |
| 3 | Tài khoản không tồn tại (`admin`), 4 luồng | `hydra -l admin -P pass_list.txt -t 4 ssh://192.168.56.101` | 01:47:43–01:47:56 | 0 mật khẩu đúng (đúng kỳ vọng) |
| 4 | Nhiều tài khoản (`testuser/admin/root/guest`), 4 luồng | `hydra -L user_list.txt -P pass_list.txt -t 4 ssh://192.168.56.101` | 01:59:24–01:59:59 | Tìm đúng `testuser/12345`; không chạy hết do bị server chặn giữa chừng |
| 5 | Wordlist lớn hơn (40 mật khẩu), 4 luồng | `hydra -l testuser -P pass_list_big.txt -t 4 ssh://192.168.56.101` | 01:49:07–01:49:38 | Tìm đúng `12345` |

### Kết quả kiểm thử

Lượt 1 (1 luồng, chậm — mỗi lần thử cách nhau ~1,5s) **không bị phát hiện bởi bất kỳ luật nào** (0 alert trong khung 01:40:12–01:40:36, xác nhận qua dữ liệu gốc đầy đủ) — cùng nhóm hiện tượng né tránh với Nmap chậm ở Kiểm thử 8. Lượt 2 (16 luồng) kích hoạt cơ chế `PerSourcePenalties` của OpenSSH (phạt 20s, xác nhận qua auth.log: *"srclimit_penalise: ... activating ipv4 penalty of 20 seconds"*), khiến các lượt ngay sau bị reset kết nối và phải chờ chạy lại; lượt 4 (nhiều tài khoản) tái hiện hiện tượng này nhiều lần dù đã giãn cách. Suricata (khung 01:39–02:01, 78 alert, chủ yếu từ lượt 2–5): SURICATA SSH invalid banner (42), ET SCAN Potential SSH Scan OUTBOUND (18), SURICATA Applayer Detect protocol only one direction (8), ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack (7), ET SCAN Potential SSH Scan (3).

### Kết luận

Khác Nmap, Hydra nhiều luồng bị Suricata phát hiện tốt nhờ rule chuyên biệt cho brute force SSH — nhưng **1 luồng duy nhất lại né được hoàn toàn**, cho thấy ngay cả cảnh báo "SSH invalid banner" (tưởng là bất thường giao thức chung, không phụ thuộc tốc độ) trên thực tế vẫn có yếu tố phụ thuộc vào mật độ kết nối. Rule "Potential SSH Scan" fire nhiều hơn khi dò nhiều tài khoản (giống hành vi scan dịch vụ). Ngoài Suricata, máy nạn nhân còn có lớp phòng thủ host-level độc lập (PerSourcePenalties) — minh hoạ phòng thủ nhiều lớp, đáng đưa vào báo cáo mục 1.2. Kết hợp với Kiểm thử 8, dữ liệu củng cố thêm: kẻ tấn công kiên nhẫn/chậm rãi là điểm yếu chung của cả bộ luật port-scan lẫn brute-force hiện tại.


## Kiểm thử 10: DoS (SYN Flood) – thời lượng khác nhau – Tuần 3

Ngày thực hiện: 19/12/2026 (UTC+7). Mục tiêu: so sánh số lần rule ngưỡng (sid 9000001) tái kích hoạt theo thời lượng, phục vụ chỉnh gap threshold (`group_incidents.py`, Ngày 5). Công cụ giống Kiểm thử 5, bọc thêm `timeout <giây>` để kiểm soát thời lượng chính xác.

| # | Thời lượng | Lệnh | Thời gian | Số gói gửi |
|---|---|---|---|---|
| 1 | Ngắn (~10s) | `sudo timeout 10 hping3 -S --flood -p 80 192.168.56.101` | 02:12:52–02:13:05 | 202.335 gói |
| 2 | Dài (~90s) | `sudo timeout 90 hping3 -S --flood -p 80 192.168.56.101` | 02:16:09–02:17:40 | 681.537 gói |

### Kết quả kiểm thử

Rule (SID 9000001) tái kích hoạt gần tỉ lệ thuận với thời lượng: ~10s → 3 lần, ~90s → 17 lần (~1 lần/5s, đúng thiết kế ngưỡng). Cảnh báo STREAM anomaly vẫn chiếm áp đảo ở cả 2 lượt (giống Kiểm thử 5): "SYN resend different seq" (4.448 / 168.947), "SYN resend with different seq ESTABLISHED" (8 / 244).

### Kết luận

Các lần rule tái kích hoạt trong 1 đợt DoS liên tục cách nhau gần như liên tục (gap ≈ 0), nên nguy cơ `group_incidents.py` tách nhầm 1 đợt dài thành nhiều sự cố là thấp — sẽ kiểm chứng cụ thể ở Ngày 5.

## Kiểm thử 11: SQL Injection nâng cao (Error-based, Time-based Blind) – Tuần 3

Ngày thực hiện: 19/12/2026 (UTC+7). DVWA (Security: Low), SQL Injection, qua `curl` (cookie PHPSESSID+security) để đo chính xác thời gian/nội dung phản hồi.

| Kỹ thuật | Payload | Thời gian | Kết quả |
|---|---|---|---|
| Baseline | `id=1` | 02:35:34 | Phản hồi bình thường, 1.52s |
| Time-based blind | `1' AND SLEEP(5)-- -` | 02:35:37 | 5.56s (chênh ~4s so với baseline) → khai thác thành công dù không có dữ liệu trả về |
| Error-based | `1' AND extractvalue(1,concat(0x7e,version()))-- -` | 02:37:39, 02:38:14 | HTTP 500 rỗng (display_errors tắt); log Apache ghi nhận lỗi XPATH rò rỉ `~11.8.6-MariaDB-5ubuntu0.1 fr...` — khai thác thành công về bản chất, chỉ bị chặn kênh hiển thị cho client |

### Kết quả kiểm thử

Suricata (khung 02:35–02:38): chỉ 5 lần "ET HUNTING curl User-Agent to Dotted Quad" (do dùng curl, không liên quan nội dung SQLi) — không signature SQLi chuyên biệt nào kích hoạt cho cả 2 kỹ thuật.

### Kết luận

Khác UNION-based (Kiểm thử 6, khớp SID 2010963 nhờ từ khóa "SELECT USER"), error-based và time-based né hoàn toàn ruleset hiện tại — ruleset chỉ nhận diện qua vài từ khóa/cấu trúc cụ thể, không tổng quát hoá cho hàm SQL khác. Lỗ hổng phát hiện (detection gap) đáng đưa vào báo cáo mục 1.2, cùng nhóm với Kiểm thử 8 và 10.

## Kiểm thử 12: SQL Injection tự động (sqlmap) – Tuần 3

Ngày thực hiện: 19/12/2026 (UTC+7). DVWA (Security: Low), SQL Injection.

```
sqlmap -u "http://192.168.56.101/DVWA/vulnerabilities/sqli/?id=1&Submit=Submit#" --cookie="PHPSESSID=...; security=low" --batch --dbs
```

Thời gian: 02:45:46–02:46:07 (~21 giây, 69 request HTTP).

### Kết quả kiểm thử

sqlmap tự xác nhận 2 kỹ thuật: time-based blind (`SLEEP(5)`) và UNION query (2 cột); nhận đúng DBMS (MySQL/MariaDB); liệt kê 2 database (`dvwa`, `information_schema`). 28/69 request trả HTTP 500 (tự thử nhiều kỹ thuật error-based). Suricata (25 alert): ET WEB_SERVER SQL Injection Select Sleep Time Delay (11), Possible SQL Injection WAITFOR DELAY in HTTP URI (4), Possible MySQL SQLi Attempt Information Schema Access (2), **ET SCAN Sqlmap SQL Injection Scan (2)**, cùng 6 signature khác (UNION SELECT, SELECT CAST, SELECT VERSION, xp_cmdshell, /etc/passwd, script tag XSS) mỗi loại 1 lần.

### Kết luận

Trái ngược Kiểm thử 11, sqlmap bị phát hiện rất mạnh — gồm cả signature nhận diện đúng công cụ (fingerprint qua User-Agent mặc định) và nhiều signature SQLi cụ thể, kể cả payload dò cho DBMS không liên quan (do sqlmap tự thử nhiều kỹ thuật/loại CSDL). Minh hoạ nguyên lý: tấn công thủ công có chủ đích né rule-based IDS tốt hơn nhiều so với quét/khai thác tự động bằng công cụ phổ biến, vốn để lại dấu vết đặc trưng dễ bị phát hiện.

## Tổng hợp kết quả

| # | Loại tấn công | Công cụ | Suricata phát hiện? | Luật/SID chính | MITRE ATT&CK (tham khảo) |
|---|---|---|---|---|---|
| 1 | Quét cổng | Nmap | Có | 8 loại luật ET SCAN | TA0007 Discovery – T1046 |
| 2 | SSH hợp lệ (benign) | ssh | Không có cảnh báo tấn công | — | — |
| 3 | Web hợp lệ qua Nginx (benign) | curl | Không có cảnh báo tấn công | — | — |
| 4 | SSH Brute Force | Hydra | Có | SID 2006546 | TA0006 Credential Access – T1110 |
| 5 | DoS SYN Flood | hping3 | Không (mặc định) / Có (luật tự viết) | SID 9000001 | TA0040 Impact – T1499.001 |
| 6a | SQL Injection (UNION-based) | Trình duyệt/DVWA | Có | SID 2010963 | TA0001 Initial Access – T1190 (metadata luật) |
| 6b | SQL Injection (boolean-based) | Trình duyệt/DVWA | Không | — | TA0001 Initial Access – T1190 |
| 7 | Web hợp lệ qua DVWA (benign) | Trình duyệt | Không có cảnh báo tấn công | — | — |
| 8 | Quét cổng đa dạng (7 biến thể) | Nmap | Có (3/7, gồm nhầm với luật DoS) | SID 9000001 (nhầm) + ET SCAN (User-Agent/cổng dịch vụ) | TA0007 Discovery – T1046 |
| 9 | SSH Brute Force đa tham số (5 biến thể) | Hydra | Có (cả 5) | SID 2006546-nhóm + ET SCAN SSH Scan | TA0006 Credential Access – T1110 |
| 10 | DoS thời lượng khác nhau (2 biến thể) | hping3 | Có (cả 2, qua luật tự viết) | SID 9000001 | TA0040 Impact – T1499.001 |
| 11 | SQL Injection nâng cao (time/error-based) | curl | Không | — | TA0001 Initial Access – T1190 |
| 12 | SQL Injection tự động | sqlmap | Có (rất mạnh, có tool-fingerprint) | ET SCAN Sqlmap + nhiều ET WEB_SERVER | TA0001 Initial Access – T1190 |

*Lưu ý: cột MITRE ATT&CK ở hầu hết các dòng là phân loại theo tri thức chung về ATT&CK (không phải lúc nào cũng có sẵn trong metadata luật Suricata tương ứng); riêng dòng 6a là metadata lấy trực tiếp từ luật SID 2010963 quan sát được trong eve.json. Đây là điểm cần xử lý khi xây dựng AI Agent: luật có sẵn mitre_tactic_id/mitre_technique_id thì agent đọc trực tiếp; luật không có thì agent cần bảng tra cứu riêng theo category/classtype.*