# Bảng đáp án tấn công

## Thông tin môi trường kiểm thử

- Múi giờ: Việt Nam (UTC+7)
- Môi trường mạng: VirtualBox, chế độ Host-only
- Máy tấn công (nguồn): Kali Linux — IP 192.168.56.102
- Máy mục tiêu (đích): Ubuntu Server — IP 192.168.56.101
- Hệ thống phát hiện: Suricata 8.0.8 (ET Open ruleset)
- Dịch vụ đồng bộ thời gian: Chrony

## Kiểm thử 1: Quét cổng và nhận diện dịch vụ (Nmap) – Tuần 1

- Ngày thực hiện: 03/12/2026
- Công cụ: Nmap 7.99

| Giờ bắt đầu | Giờ kết thúc | Công cụ | IP nguồn | IP đích | Loại |
|---|---|---|---|---|---|
| 17:36:32 | 17:38:58 | Nmap | 192.168.56.102 | 192.168.56.101 | Quét cổng và nhận diện dịch vụ |

### Kết quả kiểm thử

- Tổng số cảnh báo ET SCAN: 20.
- Số loại quy tắc ET SCAN ghi nhận: 8.
- Cảnh báo được lưu trong fast.log và eve.json.
- Dữ liệu mẫu xuất ra eve_sample.json: 40 cảnh báo.
- Chương trình Python phân tích thành công 40 cảnh báo.

### Kết luận

Suricata đã phát hiện thành công hoạt động quét mạng trong môi trường kiểm thử nội bộ. Địa chỉ IP nguồn, IP đích và thời gian cảnh báo phù hợp với phiên kiểm thử thực tế.

## Kiểm thử 2: Lưu lượng bình thường qua SSH – Tuần 2

Ngày thực hiện: 10/12/2026 (UTC+7).

| Giờ bắt đầu | Giờ kết thúc | Lệnh | IP nguồn | IP đích | Loại |
|---|---|---|---|---|---|
| 08:51:58 | 08:55:38 | ssh tv1@192.168.56.101 | 192.168.56.102 | 192.168.56.101 | Benign |

### Kết quả kiểm thử

- Đăng nhập SSH bằng mật khẩu hợp lệ thành công.
- Thực hiện các lệnh whoami, pwd, ls và uptime.
- Nhật ký Ubuntu ghi nhận một lần hết thời gian chờ xác thực lúc 08:54:18.
- Đăng nhập thành công lúc 08:54:57.
- Tổng số cảnh báo Suricata đọc được trong khoảng thời gian kiểm thử: 1.
  - LOCAL TEST ICMP: 1.
  - Cảnh báo tấn công SSH: 0.
- Không ghi nhận cảnh báo giả liên quan đến phiên SSH hợp lệ trong các bản ghi JSON hợp lệ đã kiểm tra.

## Kiểm thử 3: Web Benign qua Nginx/Docker – Tuần 2

Ngày thực hiện: 10/12/2026 (UTC+7).

| Giờ bắt đầu | Giờ kết thúc | Lệnh | IP nguồn | IP đích | Loại |
|---|---|---|---|---|---|
| 16:13:33 | 16:14:12 | curl -I http://192.168.56.101:8080 | 192.168.56.102 | 192.168.56.101 | Benign |

### Kết quả kiểm thử

- Web server: Nginx 1.31.11 chạy trên Docker.
- Phản hồi HTTP: 200 OK.
- Tổng số cảnh báo trong khoảng thời gian quan sát: 2.
  - LOCAL TEST ICMP (SID 1000001): 1 cảnh báo lưu lượng mạng nền.
  - ET HUNTING curl User-Agent to Dotted Quad (SID 2034567): 1 cảnh báo liên quan đến HTTP.
- Hoạt động thực tế là truy cập web hợp lệ, không phải tấn công.
- Cảnh báo HTTP được sử dụng làm mẫu đánh giá False Positive của hệ thống AI Agent.

*Ghi chú: bài test này dùng Nginx/Docker (cổng 8080), khác nền tảng với các bài tấn công Web khác (Apache/DVWA, cổng 80). "Kiểm thử Benign qua DVWA" (Kiểm thử 7 bên dưới) dùng cùng nền tảng với các bài tấn công, nên được ưu tiên dùng làm mẫu benign chính khi viết báo cáo.*

### Đồng bộ thời gian (ghi nhận tại thời điểm 10/12/2026)

- Ubuntu sử dụng dịch vụ Chrony.
- Kali và Ubuntu đã được đồng bộ thời gian.
- Múi giờ hiển thị: Asia/Ho_Chi_Minh (UTC+7).
- Các nhật ký thu thập trước khi đồng bộ có thể bị sai lệch thời gian. Giữ nguyên timestamp gốc để bảo toàn dữ liệu thực nghiệm.
- **Cập nhật 17/12/2026**: trước khi kiểm thử SSH Brute Force, phát hiện đồng hồ Ubuntu lệch khoảng 11 tiếng (timedatectl báo "System clock synchronized: no") dù Chrony đã cài sẵn. Nguyên nhân: lệnh timedatectl set-ntp false dùng để xử lý tạm thời đã vô tình tắt hẳn dịch vụ Chrony (hệ thống này dùng Chrony, không phải systemd-timesyncd, nên timedatectl điều khiển trực tiếp Chrony). Đã khắc phục bằng systemctl enable --now chrony, xác nhận lại qua chronyc tracking (Leap status: Normal). Các mốc giờ từ 18:51 trở đi (SSH Brute Force, DoS, SQL Injection, Benign DVWA) đáng tin cậy.

## Kiểm thử 4: SSH Brute Force (Hydra) – Tuần 2

Ngày thực hiện: 17/12/2026 (UTC+7).

| Giờ bắt đầu | Giờ kết thúc | Lệnh | IP nguồn | IP đích | Loại |
|---|---|---|---|---|---|
| 18:51:35 | 18:51:36 | hydra -l testuser -P ~/pass_list.txt -t 4 ssh://192.168.56.101 | 192.168.56.102 | 192.168.56.101 | Brute Force SSH |

### Kết quả kiểm thử

- Công cụ: Hydra v9.7, 4 luồng song song (-t 4), thử 16 mật khẩu với một tên đăng nhập (testuser).
- Mật khẩu đúng được tìm ra: 12345 (bẻ khóa thành công, 1/1 mục tiêu).
- Suricata ghi nhận 3 cảnh báo trùng thời điểm tấn công:
  - ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack (SID 2006546) — khớp đúng hành vi brute force.
  - ET SCAN Potential SSH Scan (SID 2001219).
  - ET SCAN Potential SSH Scan OUTBOUND (SID 2003068) — tên luật có chữ OUTBOUND nhưng trường direction vẫn ghi to_server (chiều vào), cần lưu ý khi đối chiếu.

### Kết luận

Suricata phát hiện thành công đợt SSH Brute Force bằng Hydra trong môi trường kiểm thử.

## Kiểm thử 5: DoS (SYN Flood) – Tuần 2

Ngày thực hiện: 17/12/2026 (UTC+7). Công cụ: hping3 (-S --flood -p 80), nhắm cổng 80 (Apache/DVWA) trên 192.168.56.101, nguồn tấn công 192.168.56.102 (Kali).

### Lần 1 – Bộ luật mặc định (ET Open)

- Không có luật nào gắn nhãn "DoS"/"Flood" được bắn ra.
- Suricata ghi nhận khoảng 170.000 cảnh báo bất thường giao thức (STREAM anomaly) trong vài chục giây, chủ yếu hai loại: "SYN resend different seq" (88.558 lần) và "SYNACK resend with different ack" (81.170 lần).
- Kết luận: bộ luật mặc định không có luật dựa trên ngưỡng để phát hiện SYN flood một cách tường minh; khối lượng cảnh báo bất thường khổng lồ là tín hiệu gián tiếp duy nhất.

### Lần 2 – Sau khi thêm luật riêng (local.rules)

Luật bổ sung (lưu tại /var/lib/suricata/rules/local.rules):

alert tcp any any -> $HOME_NET any (msg:"LOCAL DOS Possible SYN flood"; flow:to_server; flags:S; threshold: type both, track by_dst, count 200, seconds 5; classtype:attempted-dos; sid:9000001; rev:1;)

| Giờ bắt đầu | Giờ kết thúc | Lệnh | IP nguồn | IP đích | Loại |
|---|---|---|---|---|---|
| 22:13:02 | 22:13:18 | sudo timeout 15 hping3 -S --flood -p 80 192.168.56.101 | 192.168.56.102 | 192.168.56.101 | DoS – SYN Flood |

### Kết quả kiểm thử

- Luật "LOCAL DOS Possible SYN flood" (sid 9000001) bắn thành công 4 lần, cách đều nhau khoảng 5 giây (22:13:02, 22:13:07, 22:13:12, 22:13:18) — đúng với cấu hình ngưỡng 200 gói SYN/5 giây (threshold: type both).

### Kết luận

Việc bổ sung luật dựa trên ngưỡng (threshold) giúp hệ thống đưa ra cảnh báo tường minh, chính xác về thời điểm và tần suất, thay vì chỉ dựa vào số lượng lớn cảnh báo bất thường giao thức chung chung.

## Kiểm thử 6: SQL Injection – Tuần 2

Ngày thực hiện: 17/12/2026 (UTC+7). Thực hiện qua trình duyệt Kali, đăng nhập DVWA (mức bảo mật Low), mục SQL Injection.

| Giờ | Payload | IP nguồn | IP đích | Loại |
|---|---|---|---|---|
| ~22:30 | 1' OR '1'='1 | 192.168.56.102 | 192.168.56.101 | SQL Injection (boolean-based) |
| 22:31:25 | 1' UNION SELECT user,password FROM users-- - | 192.168.56.102 | 192.168.56.101 | SQL Injection (UNION-based) |

### Kết quả kiểm thử

- Payload boolean-based (OR '1'='1'): khai thác thành công trên DVWA (trả về nhiều dòng), nhưng Suricata KHÔNG ghi nhận cảnh báo nào cho yêu cầu này (xác nhận qua trường http_refer của yêu cầu kế tiếp).
- Payload UNION-based: giao diện DVWA hiển thị danh sách tên người dùng kèm mật khẩu đã băm (hash) của các tài khoản trong bảng users, xác nhận khai thác thành công. Suricata phát hiện bằng luật "ET WEB_SERVER SELECT USER SQL Injection Attempt in URI" (SID 2010963), phản hồi HTTP 200 OK, 1511 byte.
- Luật này mang sẵn metadata MITRE ATT&CK: Tactic TA0001 (Initial Access), Technique T1190 (Exploit Public-Facing Application) — agent có thể đọc trực tiếp trường này mà không cần tự tra cứu.

### Kết luận

Suricata chỉ phát hiện được biến thể SQLi chứa từ khóa đặc trưng (UNION SELECT, tên bảng "users"), không phát hiện được biến thể boolean-based đơn giản dù khai thác vẫn thành công. Đây là minh chứng cho hạn chế của phát hiện dựa trên chữ ký (signature-based) giữa các biến thể khác nhau của cùng một kỹ thuật tấn công.

## Kiểm thử 7: Benign qua DVWA – Tuần 2

Ngày thực hiện: 17/12/2026 (UTC+7). Duyệt các trang DVWA (trang chủ, Instructions, About...) bằng trình duyệt Kali, không khai thác.

| Giờ bắt đầu | Giờ kết thúc | Hoạt động | IP nguồn | IP đích | Loại |
|---|---|---|---|---|---|
| 22:08:43 | 22:25:35 | Duyệt các trang DVWA bình thường | 192.168.56.102 | 192.168.56.101 | Benign |

### Kết quả kiểm thử

- Thời lượng: ~17 phút duyệt bình thường trên cùng nền tảng Apache/DVWA dùng cho các bài tấn công khác (khác với Kiểm thử 3, dùng Nginx/Docker, cổng khác).
- Số cảnh báo tấn công ghi nhận trong khung giờ này: 0.

### Kết luận

Không phát sinh cảnh báo giả (false positive) khi duyệt DVWA như người dùng bình thường, trên cùng nền tảng dùng để kiểm thử tấn công — kết quả đáng tin cậy hơn Kiểm thử 3 để làm mẫu baseline benign.

## Kiểm thử 8: Quét cổng đa dạng (Nmap) – Tuần 3

Ngày thực hiện: 19/12/2026 (UTC+7). Mục tiêu: so sánh khả năng phát hiện của Suricata với các kỹ thuật và tốc độ quét khác nhau, từ Kali (192.168.56.102) vào Ubuntu (192.168.56.101).

| # | Giờ bắt đầu | Giờ kết thúc | Lệnh | Phát hiện |
|---|---|---|---|---|
| 1 | 01:11:05 | 01:11:36 | `sudo nmap -sS -T4 -p 1-1000 192.168.56.101` | Có (gián tiếp, qua luật DoS) |
| 2 | 01:11:58 | 01:12:13 | `sudo nmap -sT -T4 -p 1-1000 192.168.56.101` | Có (gián tiếp, qua luật DoS) |
| 3 | 01:12:22 | 01:12:40 | `sudo nmap -sV -T4 -p 1-1000 192.168.56.101` | Có (luật DoS + ET SCAN Nmap User-Agent) |
| 4 | 01:12:46 | 01:13:39 | `sudo nmap -sV -T4 -p 22,80,443,3306 192.168.56.101` | Có (ET SCAN: SSH Scan, mySQL, Nmap User-Agent) |
| 5 | 01:13:39 | ~01:13:42 | `sudo nmap -sS -T2 -p 22,80,443 192.168.56.101` | Không |
| 6 | 01:17:39 | 01:19:00 | `sudo nmap -sU --top-ports 20 192.168.56.101` | Không |
| 7 | 01:20:04 | 01:21:45 | `sudo nmap -sS -p- 192.168.56.101` (quét toàn bộ 65535 cổng) | Không |

### Kết quả kiểm thử

- Các lượt 1–3 (tốc độ `-T4` trên 1000 cổng) kích hoạt luật tự viết "LOCAL DOS Possible SYN flood" (sid 9000001) lúc 01:11:29, 01:12:07, 01:12:28 — **không phải vì có tấn công DoS thật**, mà vì luật này chỉ đếm số gói SYN tới cùng 1 IP đích trong 5 giây (`track by_dst`), không phân biệt được việc gửi SYN tới *nhiều cổng khác nhau* (quét cổng) với gửi SYN dồn dập vào *một cổng duy nhất* (ngập lụt DoS thật).
- Lượt 3 và 4 (dùng `-sV`) còn bị phát hiện thêm bởi luật "ET SCAN Nmap Scripting Engine User-Agent Detected" / "ET SCAN Possible Nmap User-Agent Observed" — do script dò phiên bản của Nmap gửi kèm User-Agent đặc trưng khi thăm dò cổng 80.
- Lượt 4 còn bị phát hiện bởi "ET SCAN Suspicious inbound to mySQL port 3306" và "ET SCAN Potential SSH Scan" — các luật này gắn cứng vào từng cổng dịch vụ cụ thể (22, 3306...), không phải cơ chế quét cổng tổng quát.
- Lượt 5 (tốc độ `-T2`, chậm), lượt 6 (UDP) và lượt 7 (quét toàn bộ 65535 cổng, tốc độ mặc định) — **không bị phát hiện bởi bất kỳ luật nào**.

### Kết luận

- Bộ luật ET Open không có cơ chế phát hiện quét cổng theo tần suất (rate-based) tổng quát; các luật "SCAN" chỉ phản ứng với dấu hiệu cụ thể (User-Agent của Nmap, hoặc cổng dịch vụ nhạy cảm được liệt kê sẵn).
- Luật DoS tự viết (ngưỡng 200 gói SYN/5 giây, chỉ theo IP đích) vô tình kiêm luôn việc phát hiện quét cổng tốc độ cao — nhầm lẫn giữa hai loại tấn công `port_scan` và `dos` do luật thiếu điều kiện phân biệt theo *số cổng đích khác nhau* trong cùng cửa sổ thời gian.
- Quét chậm (`-T2`) và quét toàn bộ cổng với tốc độ mặc định đều né được cả 2 cơ chế phát hiện hiện có — minh chứng cho hạn chế của IDS dựa theo ngưỡng/chữ ký trước kẻ tấn công kiên nhẫn.
- Ghi chú cho việc "thử ngưỡng" (Ngày 5): cần cân nhắc bổ sung điều kiện đếm số cổng đích khác nhau vào luật DoS để tách rõ 2 loại tấn công này.

## Kiểm thử 9: Brute Force SSH (Hydra) – đa dạng tham số – Tuần 3

**Mục tiêu**: Kiểm tra khả năng phát hiện của Suricata khi brute force SSH được thực hiện với các tham số khác nhau (số luồng, số tài khoản, kích thước wordlist).

**Môi trường**: Kali (192.168.56.102) → Ubuntu (192.168.56.101), cổng 22, tài khoản hợp lệ `testuser` / mật khẩu `12345`.

**Công cụ**: Hydra v9.7

| # | Tham số | Lệnh | Thời gian | Kết quả Hydra |
|---|---------|------|-----------|----------------|
| 1 | 1 luồng, wordlist nhỏ (16 mật khẩu) | `hydra -l testuser -P pass_list.txt -t 1 ssh://192.168.56.101` | 01:40:12–01:40:36 | Tìm đúng `12345` |
| 2 | 16 luồng, wordlist nhỏ | `hydra -l testuser -P pass_list.txt -t 16 ssh://192.168.56.101` | 01:41:42–01:41:50 | Tìm đúng `12345`; 2/16 kết nối bị server reset |
| 3 | Tài khoản không tồn tại (`admin`), 4 luồng | `hydra -l admin -P pass_list.txt -t 4 ssh://192.168.56.101` | 01:47:43–01:47:56 | 0 mật khẩu đúng (đúng kỳ vọng) |
| 4 | Nhiều tài khoản (`testuser/admin/root/guest`), 4 luồng | `hydra -L user_list.txt -P pass_list.txt -t 4 ssh://192.168.56.101` | 01:59:24–01:59:59 | Tìm đúng `testuser/12345`; không chạy hết các tài khoản còn lại do bị server chặn giữa chừng (xem Nhận xét) |
| 5 | Wordlist lớn hơn (40 mật khẩu), 4 luồng | `hydra -l testuser -P pass_list_big.txt -t 4 ssh://192.168.56.101` | 01:49:07–01:49:38 | Tìm đúng `12345` |

**Phát hiện ngoài Suricata**: Lượt 2 (16 luồng) kích hoạt cơ chế chống brute-force tích hợp trong OpenSSH (`PerSourcePenalties`), xác nhận qua `auth.log`: *"srclimit_penalise: 192.168.56.102/32: activating ipv4 penalty of 20 seconds"*. Các lượt chạy ngay sau đó bị reset kết nối ngay lập tức và phải chạy lại sau khi đợi. Lượt 4 (nhiều tài khoản song song) tái hiện hiện tượng này nhiều lần ngay cả khi đã giãn cách — cho thấy thử nhiều username cùng lúc dễ kích hoạt lại cơ chế phạt hơn so với 1 username.

**Kết quả phát hiện của Suricata** (khung giờ 01:39–02:01, tổng 78 alert từ 192.168.56.102):

| Signature | Số lượng |
|---|---|
| SURICATA SSH invalid banner | 42 |
| ET SCAN Potential SSH Scan OUTBOUND | 18 |
| SURICATA Applayer Detect protocol only one direction | 8 |
| ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack | 7 |
| ET SCAN Potential SSH Scan | 3 |

**Nhận xét**: Trái với Nmap (nhiều kiểu scan né được phát hiện), Hydra bị Suricata phát hiện tốt — có hẳn rule chuyên biệt cho brute force SSH (`ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack`). Rule "Potential SSH Scan" có xu hướng fire nhiều hơn ở lượt nhiều tài khoản, vì hành vi dò nhiều username trông giống scan dịch vụ. Ngoài tầng Suricata, máy nạn nhân còn có lớp phòng thủ host-level độc lập (`PerSourcePenalties` của OpenSSH) tự chặn kết nối khi brute force dồn dập — đáng đưa vào báo cáo mục 1.2 như minh họa phòng thủ nhiều lớp, không chỉ riêng IDS mạng.

## Kiểm thử 10: DoS (SYN Flood) – thời lượng khác nhau – Tuần 3

**Mục tiêu**: So sánh số lần rule ngưỡng tự viết (SID 9000001) tái kích hoạt theo thời lượng tấn công khác nhau, phục vụ việc chỉnh gap threshold ở `group_incidents.py` (nhiệm vụ Ngày 5).

**Môi trường/Công cụ**: giống Kiểm thử 5 — `hping3 -S --flood -p 80`, Kali (192.168.56.102) → Ubuntu (192.168.56.101), bọc thêm `timeout <giây>` để kiểm soát thời lượng chính xác.

| # | Thời lượng | Lệnh | Thời gian | Số gói gửi |
|---|---|---|---|---|
| 1 | Ngắn (~10s) | `sudo timeout 10 hping3 -S --flood -p 80 192.168.56.101` | 02:12:52–02:13:05 | 202.335 gói |
| 2 | Dài (~90s) | `sudo timeout 90 hping3 -S --flood -p 80 192.168.56.101` | 02:16:09–02:17:40 | 681.537 gói |

**Kết quả phát hiện Suricata**:

| Signature | Lượt ngắn (~10s) | Lượt dài (~90s) |
|---|---|---|
| SURICATA STREAM 3way handshake SYN resend different seq on SYN recv | 4.448 | 168.947 |
| SURICATA STREAM ESTABLISHED SYN resend with different seq | 8 | 244 |
| LOCAL DOS Possible SYN flood (SID 9000001) | 3 | 17 |

**Nhận xét**: Rule ngưỡng tự viết (threshold 200 gói/5 giây) tái kích hoạt gần như tỉ lệ thuận với thời lượng tấn công (~10s → 3 lần, ~90s → 17 lần, tương ứng ~1 lần/5 giây đúng thiết kế ngưỡng). Cảnh báo bất thường giao thức (STREAM anomaly) vẫn chiếm áp đảo ở cả 2 lượt, giống Kiểm thử 5. Vì các lần rule tái kích hoạt trong cùng 1 đợt DoS liên tục cách nhau gần như liên tục (gap ≈ 0), nguy cơ `group_incidents.py` tách nhầm 1 đợt DoS dài thành nhiều sự cố là thấp — sẽ kiểm chứng cụ thể ở bước Ngày 5.

## Kiểm thử 11: SQL Injection nâng cao (Error-based, Time-based Blind) – Tuần 3

**Mục tiêu**: Bổ sung các kỹ thuật SQL Injection khác ngoài boolean/UNION (Tuần 2), kiểm tra khả năng phát hiện của Suricata với các kỹ thuật này.

**Môi trường**: DVWA (Security: Low), mục SQL Injection, Kali (192.168.56.102) → Ubuntu (192.168.56.101). Thực hiện qua `curl` (kèm cookie PHPSESSID+security) để đo chính xác thời gian phản hồi và nội dung trả về.

| Kỹ thuật | Payload | Thời gian | Kết quả |
|---|---|---|---|
| Baseline | `id=1` | 02:35:34 | Phản hồi bình thường, 1.52s |
| Time-based blind | `1' AND SLEEP(5)-- -` | 02:35:37 | Phản hồi mất 5.56s (chênh ~4s so với baseline) → xác nhận khai thác thành công dù không có dữ liệu trả về trực tiếp |
| Error-based | `1' AND extractvalue(1,concat(0x7e,version()))-- -` | 02:37:39, 02:38:14 | HTTP 500, body rỗng (PHP `display_errors` tắt nên không trả lỗi cho client); log Apache (`/var/log/apache2/error.log`) ghi nhận lỗi XPATH kèm dữ liệu rò rỉ: `~11.8.6-MariaDB-5ubuntu0.1 fr...` — xác nhận khai thác THÀNH CÔNG về bản chất, chỉ bị chặn kênh hiển thị cho client |

**Kết quả phát hiện của Suricata** (khung giờ 02:35–02:38): chỉ có 5 lần `ET HUNTING curl User-Agent to Dotted Quad` (cảnh báo chung do dùng `curl` truy cập thẳng bằng IP, không liên quan nội dung SQLi) — **không có signature SQL Injection chuyên biệt nào được kích hoạt** cho cả time-based lẫn error-based.

**Nhận xét**: Khác với UNION-based ở Kiểm thử 6 (khớp đúng SID 2010963 nhờ chuỗi "SELECT USER" trong URI), các kỹ thuật error-based (`extractvalue`, `concat`, `version()`) và time-based (`SLEEP`) hoàn toàn né được bộ luật hiện tại — ruleset chỉ nhận diện SQLi qua một vài từ khóa/cấu trúc cụ thể, không tổng quát hoá cho các hàm SQL khác. Đây là lỗ hổng phát hiện (detection gap) đáng đưa vào báo cáo mục 1.2, cùng nhóm với phát hiện ở Kiểm thử 8 và 10.

## Tổng hợp kết quả

| # | Loại tấn công | Công cụ | Suricata phát hiện? | Luật/SID chính | MITRE ATT&CK (tham khảo) |
|---|---|---|---|---|---|
| 1 | Quét cổng | Nmap | Có | 8 loại luật ET SCAN | TA0007 Discovery – T1046 Network Service Discovery |
| 2 | SSH hợp lệ (benign) | ssh | Không có cảnh báo tấn công | — | — |
| 3 | Web hợp lệ qua Nginx (benign) | curl | Không có cảnh báo tấn công | — | — |
| 4 | SSH Brute Force | Hydra | Có | SID 2006546 | TA0006 Credential Access – T1110 Brute Force |
| 5 | DoS SYN Flood | hping3 | Không (luật mặc định) / Có (luật tự viết) | SID 9000001 (local.rules) | TA0040 Impact – T1498 Network Denial of Service |
| 6a | SQL Injection (UNION-based) | Trình duyệt / DVWA | Có | SID 2010963 | TA0001 Initial Access – T1190 (có sẵn trong metadata luật) |
| 6b | SQL Injection (boolean-based) | Trình duyệt / DVWA | Không | — | TA0001 Initial Access – T1190 (không có luật khớp) |
| 7 | Web hợp lệ qua DVWA (benign) | Trình duyệt | Không có cảnh báo tấn công | — | — |

*Lưu ý: cột MITRE ATT&CK ở các dòng 1, 2, 4, 5 là phân loại kỹ thuật theo tri thức chung về ATT&CK (không phải lúc nào cũng có sẵn trong metadata của luật Suricata tương ứng); riêng dòng 6a là metadata lấy trực tiếp từ chính luật SID 2010963 đã quan sát được trong eve.json. Đây là điểm cần xử lý khi xây dựng AI Agent: với luật có sẵn mitre_tactic_id/mitre_technique_id thì agent đọc trực tiếp; với luật không có, agent cần một bảng tra cứu (mapping) riêng dựa theo category/classtype của luật.