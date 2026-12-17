# Bảng đáp án tấn công

## 1. Thông tin môi trường kiểm thử

- Ngày thực hiện: 03/12/2026
- Múi giờ: Việt Nam (UTC+7)
- Môi trường: VirtualBox Host-only
- Máy nguồn: Kali Linux
- IP nguồn: 192.168.56.102
- Máy đích: Ubuntu Server
- IP đích: 192.168.56.101
- Công cụ kiểm thử: Nmap 7.99
- Hệ thống phát hiện: Suricata 8.0.8

## 2. Bảng kết quả kiểm thử

| Giờ bắt đầu | Giờ kết thúc | Công cụ | IP nguồn | IP đích | Loại |
|---|---|---|---|---|---|
| 17:36:32 | 17:38:58 | Nmap | 192.168.56.102 | 192.168.56.101 | Quét cổng và nhận diện dịch vụ |

Thời gian trên là khoảng thời gian ghi nhận toàn bộ phiên kiểm thử.

## 3. Kết quả phát hiện của Suricata

- Tổng số cảnh báo ET SCAN: 20.
- Số loại quy tắc ET SCAN ghi nhận: 8.
- Cảnh báo được lưu trong fast.log và eve.json.
- Dữ liệu mẫu xuất ra eve_sample.json: 40 cảnh báo.
- Chương trình Python phân tích thành công 40 cảnh báo.

## 4. Kết luận

Suricata đã phát hiện thành công hoạt động quét mạng trong môi trường kiểm thử nội bộ. Địa chỉ IP nguồn, IP đích và thời gian cảnh báo phù hợp với phiên kiểm thử thực tế.

## Kiểm thử lưu lượng bình thường – Tuần 2

Ngày thực hiện: 10/12/2026 (UTC+7).

| Giờ bắt đầu | Giờ kết thúc | Lệnh | IP nguồn | IP đích | Loại |
|---|---|---|---|---|---|
| 08:51:58 | 08:55:38 | ssh tv1@192.168.56.101 | 192.168.56.102 | 192.168.56.101 | benign |

### Kết quả kiểm thử

- Đăng nhập SSH bằng mật khẩu hợp lệ thành công.
- Thực hiện các lệnh whoami, pwd, ls và uptime.
- Nhật ký Ubuntu ghi nhận một lần hết thời gian chờ xác thực lúc 08:54:18.
- Đăng nhập thành công lúc 08:54:57.
- Tổng số cảnh báo Suricata đọc được trong khoảng thời gian kiểm thử: 1.
- Cảnh báo LOCAL TEST ICMP: 1.
- Cảnh báo tấn công SSH: 0.
- Không ghi nhận cảnh báo giả liên quan đến phiên SSH hợp lệ trong các bản ghi JSON hợp lệ đã kiểm tra.

## Kiểm thử Web Benign – Tuần 2

Ngày thực hiện: 10/12/2026 (UTC+7).

| Giờ bắt đầu | Giờ kết thúc | Lệnh | IP nguồn | IP đích | Loại |
|---|---|---|---|---|---|
| 16:13:33 | 16:14:12 | curl -I http://192.168.56.101:8080 | 192.168.56.102 | 192.168.56.101 | benign |

### Kết quả kiểm thử

- Web server: Nginx 1.31.11 chạy trên Docker.
- Phản hồi HTTP: 200 OK.
- Tổng số cảnh báo trong khoảng thời gian quan sát: 2.
- LOCAL TEST ICMP (SID 1000001): 1 cảnh báo lưu lượng mạng nền.
- ET HUNTING curl User-Agent to Dotted Quad (SID 2034567): 1 cảnh báo liên quan đến HTTP.
- Hoạt động thực tế là truy cập web hợp lệ, không phải tấn công.
- Cảnh báo HTTP được sử dụng làm mẫu đánh giá False Positive của hệ thống AI Agent.

### Đồng bộ thời gian

- Ubuntu sử dụng dịch vụ Chrony.
- Kali và Ubuntu đã được đồng bộ thời gian.
- Múi giờ hiển thị: Asia/Ho_Chi_Minh (UTC+7).
- Các nhật ký thu thập trước khi đồng bộ có thể bị sai lệch thời gian. Giữ nguyên timestamp gốc để bảo toàn dữ liệu thực nghiệm.

## Kiểm thử SSH Brute Force (Hydra) – Tuần 2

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
- Kết luận: Suricata phát hiện thành công đợt SSH Brute Force bằng Hydra trong môi trường kiểm thử.
## Kiểm thử DoS (SYN Flood) – Tuần 2

Ngày thực hiện: 17/12/2026 (UTC+7). Công cụ: hping3 (-S --flood -p 80), nhắm cổng 80 (Apache/DVWA) trên 192.168.56.101, nguồn tấn công 192.168.56.102 (Kali).

### Lần 1 – Bộ luật mặc định (ET Open)

- Không có luật nào gắn nhãn "DoS"/"Flood" được bắn ra.
- Suricata ghi nhận khoảng 170.000 cảnh báo bất thường giao thức (STREAM anomaly) trong vài chục giây, chủ yếu hai loại: "SYN resend different seq" (88.558 lần) và "SYNACK resend with different ack" (81.170 lần).
- Kết luận: bộ luật mặc định không có luật dựa trên ngưỡng để phát hiện SYN flood một cách tường minh; khối lượng cảnh báo bất thường khổng lồ là tín hiệu gián tiếp duy nhất.

### Lần 2 – Sau khi thêm luật riêng (local.rules)

Luật bổ sung:
alert tcp any any -> $HOME_NET any (msg:"LOCAL DOS Possible SYN flood"; flow:to_server; flags:S; threshold: type both, track by_dst, count 200, seconds 5; classtype:attempted-dos; sid:9000001; rev:1;)

| Giờ bắt đầu | Giờ kết thúc | Lệnh | IP nguồn | IP đích | Loại |
|---|---|---|---|---|---|
| 22:13:02 | 22:13:18 | sudo timeout 15 hping3 -S --flood -p 80 192.168.56.101 | 192.168.56.102 | 192.168.56.101 | DoS – SYN Flood |

- Kết quả: luật "LOCAL DOS Possible SYN flood" (sid 9000001) bắn thành công 4 lần, cách đều nhau khoảng 5 giây (22:13:02, 22:13:07, 22:13:12, 22:13:18) — đúng với cấu hình ngưỡng 200 gói SYN/5 giây (threshold: type both).
- Kết luận: việc bổ sung luật dựa trên ngưỡng giúp hệ thống đưa ra cảnh báo tường minh, chính xác về thời điểm và tần suất, thay vì chỉ dựa vào số lượng lớn cảnh báo bất thường giao thức chung chung.
- Cập nhật 17/12/2026: trước khi kiểm thử SSH Brute Force, phát hiện đồng hồ Ubuntu lệch khoảng 11 tiếng (timedatectl báo System clock synchronized: no) dù Chrony đang cài sẵn. Nguyên nhân: lệnh timedatectl set-ntp false dùng để xử lý tạm thời đã vô tình tắt hẳn dịch vụ Chrony (hệ thống này dùng Chrony, không phải systemd-timesyncd, nên timedatectl điều khiển trực tiếp Chrony). Đã khắc phục bằng systemctl enable --now chrony, xác nhận lại qua chronyc tracking (Leap status: Normal). Các mốc giờ từ 18:51 trở đi (SSH Brute Force, DoS) đáng tin cậy.