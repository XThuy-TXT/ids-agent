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

| 18:33:02 | 18:33:10 | hydra -l testuser -P ~/pass_list.txt -t 4 ssh://192.168.56.101 | <IP Kali> | 192.168.56.101 | Brute Force SSH (16 lượt thử, bẻ khóa thành công: 12345) |