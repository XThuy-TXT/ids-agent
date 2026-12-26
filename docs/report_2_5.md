# 2.5. Thiết kế cơ sở dữ liệu

## 2.5.1. Sơ đồ quan hệ

CSDL `app/ids.db` dùng SQLite, gồm ba bảng xoay quanh bảng `incidents`: mỗi sự cố có tối đa một kết quả phân tích hiện hành (quan hệ 1 – 0..1 với `analyses`) và nhiều cảnh báo gốc (quan hệ 1 – 0..n với `alerts`) (Hình 2.15). SQLite được chọn vì không cần máy chủ, cả CSDL nằm trong một file, đủ cho khối lượng dữ liệu của lab và dễ đem theo khi demo.

![Hình 2.15. Sơ đồ quan hệ cơ sở dữ liệu](img/tv3_quan_he.png)

**Hình 2.15. Sơ đồ quan hệ cơ sở dữ liệu**

PK là khóa chính, FK là khóa ngoại, U là ràng buộc duy nhất. Hai khóa ngoại cùng tham chiếu `incidents.incident_id`. Chỉ `analyses.incident_id` có ràng buộc duy nhất, nên một sự cố có thể có nhiều cảnh báo nhưng tối đa một kết quả hiện hành.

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

- **Một kết quả hiện hành cho mỗi sự cố.** `UNIQUE (incident_id)` trên `analyses` giúp nạp lại cùng một file kết quả mà không tạo bản ghi trùng. Loader dùng `INSERT … ON CONFLICT DO UPDATE` thay cho `INSERT OR REPLACE`: REPLACE xóa dòng cũ rồi chèn lại, kích hoạt `ON DELETE CASCADE` và làm mất kết quả đã duyệt.
- **Ràng buộc giá trị ngay trong CSDL.** Bộ giá trị `attack_type`, `severity`, `status` được cả nhóm chốt trong `docs/schema.md` và ép bằng `CHECK`, nên dữ liệu sai định dạng bị từ chối khi nạp, không lọt tới dashboard.
- **Lưu danh sách bằng JSON.** `signatures`, `dest_ports`, `mitigation_ids` là danh sách ngắn, luôn đọc cùng cả bản ghi và không cần truy vấn theo phần tử, nên lưu dạng chuỗi JSON (`json.dumps`) thay vì tách bảng phụ.
- **Toàn vẹn tham chiếu.** Khóa ngoại có `ON DELETE CASCADE`; SQLite chỉ kiểm tra khóa ngoại khi bật `PRAGMA foreign_keys = ON`, được bật sẵn trong `app/db.py`.
- **Chống trùng cảnh báo gốc.** Cảnh báo ICMP không có cổng (`NULL`), mà SQLite coi hai `NULL` là khác nhau trong ràng buộc UNIQUE. Vì vậy `ux_alerts_dedup` dùng `IFNULL` để thay cổng trống bằng −1 trong chỉ mục duy nhất.
- **Chỉ mục** trên `analyses(status)`, `analyses(severity)`, `alerts(incident_id)` phục vụ lọc hàng đợi và mở chi tiết sự cố trên dashboard.
- **Nâng cấp không mất dữ liệu.** `app/db.py` tự thêm các cột mới vào CSDL cũ (`ALTER TABLE … ADD COLUMN`); chỉ khi đổi ràng buộc `CHECK` mới cần tạo lại bằng `load_incidents.py --reset`.
