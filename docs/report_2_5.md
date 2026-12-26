# 2.5. Thiết kế cơ sở dữ liệu

## 2.5.1. Sơ đồ quan hệ

Hệ thống dùng SQLite (`app/ids.db`) để lưu sự cố, cảnh báo và kết quả phân tích trong một tệp. Cách này phù hợp với lab một người dùng và không cần máy chủ riêng.

![Hình 2.15. Sơ đồ quan hệ cơ sở dữ liệu](img/tv3_quan_he.png)

**Hình 2.15. Sơ đồ quan hệ cơ sở dữ liệu**

PK là khóa chính, FK là khóa ngoại và U là ràng buộc duy nhất. Một sự cố có thể có nhiều cảnh báo trong `alerts` nhưng tối đa một kết quả trong `analyses`. Hai bảng cùng tham chiếu `incidents.incident_id`.

## 2.5.2. Các bảng

**Bảng 2.3. Bảng `incidents` – sự cố do pipeline tạo ra**

| Cột | Kiểu | Ý nghĩa |
|---|---|---|
| `incident_id` | INTEGER, khóa chính | Mã sự cố |
| `src_ip`, `dst_ip` | TEXT | Cặp IP nguồn, đích |
| `start_time`, `end_time` | TEXT (ISO 8601) | Thời điểm cảnh báo đầu và cuối; `CHECK (end_time >= start_time)` |
| `alert_count` | INTEGER | Số cảnh báo; `CHECK (alert_count >= 0)` |
| `signatures`, `dest_ports` | TEXT (JSON) | Danh sách tên luật, danh sách cổng đích |
| `context` | TEXT (JSON), có thể rỗng | Ngữ cảnh bổ sung từ pipeline |

**Bảng 2.4. Bảng `analyses` – kết quả phân tích của agent**

| Cột | Kiểu | Ý nghĩa |
|---|---|---|
| `analysis_id` | INTEGER, khóa chính tự tăng | Mã kết quả |
| `incident_id` | INTEGER, khóa ngoại, UNIQUE | Sự cố được phân tích |
| `attack_type` | TEXT | `port_scan`, `ssh_bruteforce`, `web_attack`, `dos`, `benign` (ràng buộc `CHECK`) |
| `severity` | TEXT | `low`, `medium`, `high` (ràng buộc `CHECK`) |
| `attack_technique` | TEXT | Mã ATT&CK, ví dụ `T1499.001`; rỗng khi benign |
| `mitigation_ids` | TEXT (JSON) | Danh sách mã biện pháp, ví dụ `["M1036","M1032"]` |
| `mitigation`, `explanation` | TEXT | Biện pháp và giải thích bằng lời |
| `model` | TEXT | Model và cấu hình sinh kết quả |
| `processing_ms` | INTEGER | Thời gian xử lý sự cố |
| `status` | TEXT, mặc định `pending` | `pending`, `confirmed`, `rejected` (ràng buộc `CHECK`) |
| `created_at`, `reviewed_at` | TEXT | Lúc tạo kết quả; lúc người vận hành duyệt |

**Bảng 2.5. Bảng `alerts` – cảnh báo gốc của từng sự cố**

| Cột | Kiểu | Ý nghĩa |
|---|---|---|
| `alert_id` | INTEGER, khóa chính tự tăng | Mã cảnh báo |
| `incident_id` | INTEGER, khóa ngoại | Sự cố chứa cảnh báo |
| `ts` | TEXT (ISO 8601, giờ Việt Nam) | Thời điểm cảnh báo |
| `src_ip`, `src_port`, `dest_ip`, `dest_port`, `proto` | TEXT / INTEGER | Thông tin luồng |
| `signature_id`, `signature`, `category`, `severity` | INTEGER / TEXT | Luật đã khớp và mức độ của Suricata (1 nghiêm trọng nhất) |

## 2.5.3. Các quyết định thiết kế

- **Mỗi sự cố có tối đa một kết quả hiện hành.** Khi trùng `incident_id`, bộ nạp cập nhật hàng cũ, lấy trạng thái từ đầu vào (mặc định `pending`) và xóa thời điểm duyệt.
- SQLite dùng `CHECK` để giới hạn giá trị của `attack_type`, `severity` và `status` theo quy ước trong `docs/schema.md`.
- Các danh sách ngắn như `signatures`, `dest_ports` và `mitigation_ids` được lưu dưới dạng JSON vì ứng dụng luôn đọc cả danh sách.
- **Toàn vẹn tham chiếu.** Khóa ngoại có `ON DELETE CASCADE`; SQLite chỉ kiểm tra khóa ngoại khi bật `PRAGMA foreign_keys = ON`, được bật sẵn trong `app/db.py`.
- Chỉ mục `ux_alerts_dedup` dùng `IFNULL` để thay cổng trống bằng −1 khi so sánh, tránh nạp trùng cảnh báo ICMP.
- **Chỉ mục** trên `analyses(status)`, `analyses(severity)`, `alerts(incident_id)` phục vụ lọc hàng đợi và mở chi tiết sự cố trên dashboard.
- **Nâng cấp không mất dữ liệu.** `app/db.py` tự thêm các cột mới vào CSDL cũ (`ALTER TABLE … ADD COLUMN`); chỉ khi đổi ràng buộc `CHECK` mới cần tạo lại bằng `load_incidents.py --reset`.
