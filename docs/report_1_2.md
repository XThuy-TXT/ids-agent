# 1.2. Hệ thống phát hiện/ngăn chặn xâm nhập (IDS/IPS) — Suricata

## 1.2.1. Khái niệm IDS/IPS

Hệ thống phát hiện xâm nhập (Intrusion Detection System – IDS) giám sát lưu lượng mạng hoặc hành vi hệ thống để phát hiện các dấu hiệu tấn công, dựa trên hai cách tiếp cận chính: phát hiện theo chữ ký (signature-based — so khớp mẫu đã biết trước) và phát hiện theo bất thường (anomaly-based — so sánh với hành vi "bình thường" đã học hoặc cấu hình sẵn). Hệ thống ngăn chặn xâm nhập (IPS) mở rộng thêm khả năng chủ động chặn lưu lượng độc hại, thay vì chỉ cảnh báo. Trong phạm vi đồ án, Suricata được triển khai ở chế độ IDS (giám sát thụ động qua cổng mirror/host-only, không chặn trực tiếp).

## 1.2.2. Suricata — kiến trúc và cách hoạt động

Suricata (phiên bản 8.0.8 dùng trong đồ án) là một engine IDS/IPS mã nguồn mở, xử lý gói tin qua các tầng: bắt gói (packet capture) → giải mã giao thức (decode) → tái hợp luồng (stream reassembly, TCP/UDP) → nhận diện giao thức tầng ứng dụng (app-layer parsing: HTTP, SSH, TLS...) → so khớp luật (rule matching) → sinh cảnh báo/log. Nhờ tách riêng tầng app-layer, Suricata không chỉ so khớp theo nội dung thô (raw payload) mà còn hiểu được ngữ nghĩa giao thức — ví dụ phân biệt được một phiên SSH có banner không hợp lệ (`SURICATA SSH invalid banner`) hay một yêu cầu HTTP có cấu trúc bất thường (`SURICATA HTTP Response excessive header repetition`), đây là các cảnh báo tự sinh từ engine giải mã giao thức, không phải từ luật do con người viết.

Bộ luật sử dụng trong đồ án là **ET Open** (Emerging Threats Open ruleset) — một tập luật cộng đồng, miễn phí, cập nhật thường xuyên, cùng với một tập luật tự viết bổ sung (`local.rules`) để lấp khoảng trống phát hiện riêng cho môi trường lab.

## 1.2.3. Cấu trúc luật (rule) trong Suricata

Một luật Suricata gồm 2 phần: **header** (hành động, giao thức, địa chỉ/cổng nguồn-đích, chiều luồng) và **options** (các điều kiện so khớp cụ thể, đặt trong ngoặc). Ví dụ luật tự viết dùng để phát hiện SYN flood trong đồ án (lưu tại `/var/lib/suricata/rules/local.rules`):

```
alert tcp any any -> $HOME_NET any (msg:"LOCAL DOS Possible SYN flood"; flow:to_server; flags:S; threshold: type both, track by_dst, count 200, seconds 5; classtype:attempted-dos; sid:9000001; rev:1;)
```

- `alert tcp any any -> $HOME_NET any`: header — ghi cảnh báo (không chặn) cho gói TCP từ bất kỳ đâu tới mạng nội bộ.
- `flow:to_server; flags:S`: chỉ xét gói SYN gửi tới server (bắt đầu bắt tay 3 bước).
- `threshold: type both, track by_dst, count 200, seconds 5`: đây là phần quan trọng nhất — **luật ngưỡng (threshold rule)**, chỉ sinh cảnh báo khi có từ 200 gói SYN trở lên tới cùng 1 IP đích trong cửa sổ 5 giây, thay vì cảnh báo cho từng gói riêng lẻ.
- `sid:9000001; rev:1`: mã định danh (signature ID) và số phiên bản của luật.

Qua thực nghiệm (Kiểm thử 5, 10), luật ngưỡng này hoạt động đúng thiết kế — số lần cảnh báo tái kích hoạt tỉ lệ thuận với thời lượng tấn công (~1 lần/5 giây). Tuy nhiên, thực nghiệm ở Kiểm thử 8 cũng phát hiện một hạn chế: vì luật chỉ theo dõi theo **IP đích** (`track by_dst`) mà không phân biệt **số cổng đích khác nhau**, một đợt quét cổng tốc độ cao (Nmap `-T4`) cũng vô tình kích hoạt đúng luật này — gây nhầm lẫn giữa hai loại tấn công `port_scan` và `dos`. Đây là minh chứng cụ thể cho việc thiết kế luật ngưỡng cần cân nhắc kỹ điều kiện theo dõi (track by) để tránh chồng lấn giữa các loại tấn công khác nhau.

Ngoài luật ngưỡng, ET Open còn sử dụng luật so khớp nội dung trực tiếp (content matching), ví dụ luật phát hiện SQL Injection UNION-based (SID 2010963) so khớp chuỗi đặc trưng "SELECT USER" trong URI. Một số luật này còn mang sẵn metadata MITRE ATT&CK (`mitre_tactic_id`, `mitre_technique_id`) ngay trong trường `metadata` của luật, cho phép AI Agent đọc trực tiếp mà không cần tra cứu thêm; các luật không có metadata này (phần lớn các luật tự viết hoặc luật cũ) cần một bảng tra cứu riêng dựa theo `category`/`classtype` — đây chính là lý do nhóm xây dựng công cụ tra cứu MITRE ATT&CK riêng (`agent/attack_lookup.py`) thay vì chỉ dựa vào LLM đoán.

## 1.2.4. Định dạng nhật ký EVE JSON

Suricata ghi log ở hai định dạng song song: `fast.log` (dạng text ngắn gọn, 1 dòng/cảnh báo, phục vụ đọc nhanh) và `eve.json` (dạng JSON có cấu trúc, 1 object/dòng, phục vụ xử lý tự động). Đồ án sử dụng `eve.json` làm nguồn dữ liệu chính cho pipeline. Mỗi bản ghi cảnh báo (`event_type: "alert"`) gồm các trường chính:

| Trường | Ý nghĩa |
|---|---|
| `timestamp` | Thời điểm cảnh báo (ISO8601, kèm múi giờ hệ thống) |
| `src_ip`, `src_port` | IP/cổng nguồn |
| `dest_ip`, `dest_port` | IP/cổng đích |
| `proto` | Giao thức (TCP/UDP/ICMP) |
| `alert.signature_id` | Mã luật (SID) đã khớp |
| `alert.signature` | Tên/mô tả luật |
| `alert.category`, `alert.severity` | Phân loại và mức độ nghiêm trọng |

Đây chính là các trường được `pipeline/parse_eve.py` trích xuất thành CSV, sau đó `pipeline/group_incidents.py` gom nhóm theo cặp (IP nguồn, IP đích) và khoảng cách thời gian giữa các cảnh báo liên tiếp để tạo thành "sự cố" (incident) — đơn vị dữ liệu mà AI Agent sẽ phân tích.

## 1.2.5. Minh chứng thực nghiệm và hạn chế phát hiện ghi nhận được

Qua 12 lượt kiểm thử trên môi trường lab cô lập (VirtualBox host-only, Kali 192.168.56.102 → Ubuntu 192.168.56.101), một số kết luận đáng chú ý về khả năng và hạn chế của Suricata/ET Open:

1. **Phát hiện tốt với công cụ tấn công "ồn ào"**: SSH Brute Force bằng Hydra (nhiều luồng) và SQL Injection tự động bằng sqlmap đều bị phát hiện mạnh, bao gồm cả các luật nhận diện đúng công cụ (ví dụ `ET SCAN Sqlmap SQL Injection Scan`, `ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack`) — vì các công cụ này tạo ra khối lượng/tần suất kết nối và payload đặc trưng, dễ so khớp.

2. **Kẻ tấn công kiên nhẫn né được phần lớn luật dựa trên ngưỡng/chữ ký**: quét cổng chậm (`nmap -T2`), quét UDP, quét toàn dải 65535 cổng ở tốc độ mặc định, và brute force SSH 1 luồng duy nhất đều **không sinh ra bất kỳ cảnh báo nào** — kể cả cảnh báo bất thường giao thức chung (`SURICATA SSH invalid banner`), vốn tưởng chừng không phụ thuộc tốc độ tấn công.

3. **Hạn chế tổng quát hoá của luật so khớp chữ ký**: cùng một kỹ thuật SQL Injection nhưng khác biến thể payload cho kết quả phát hiện khác nhau hoàn toàn — UNION-based khớp đúng luật (chứa từ khóa "SELECT USER"), trong khi boolean-based, error-based (`extractvalue`) và time-based blind (`SLEEP`) đều né được, dù cả 3 đều khai thác thành công về bản chất (xác nhận qua log ứng dụng phía server, ví dụ dữ liệu phiên bản MariaDB bị rò rỉ trong log Apache dù không hiển thị cho client).

4. **Phòng thủ nhiều lớp ngoài IDS mạng**: hệ điều hành nạn nhân (Ubuntu, OpenSSH) có cơ chế chống brute-force riêng (`PerSourcePenalties`, giới thiệu từ OpenSSH 9.8+) tự động phạt/chặn kết nối từ 1 IP nguồn khi phát hiện xác thực thất bại dồn dập — hoạt động độc lập, bổ sung cho Suricata ở tầng mạng.

Những phát hiện này cho thấy hiệu quả của IDS dựa trên luật phụ thuộc rất nhiều vào **mức độ "ồn ào"** của kỹ thuật tấn công, và là cơ sở thực nghiệm quan trọng để đánh giá giới hạn của cách tiếp cận signature/threshold-based trước khi đưa dữ liệu vào AI Agent phân tích (chương 2).