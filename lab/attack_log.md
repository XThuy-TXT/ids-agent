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