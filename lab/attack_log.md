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