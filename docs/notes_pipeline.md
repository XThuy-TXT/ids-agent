# Ghi chú pipeline: chọn ngưỡng gap cho group_incidents.py

## Thử nghiệm (Tuần 3, Ngày 5)

So sánh 3 ngưỡng gap (2 / 5 / 10 phút) trên cùng bộ dữ liệu 202 cảnh báo (`alerts_tmp.csv`, xuất từ `data/sample/eve_sample.json`), đối chiếu với nhãn ground truth (`data/labels_lab.json`) bằng `lab/match_labels.py`.

> **Cập nhật (Tuần 4):** số liệu dưới đây đã tính lại theo bộ nhãn hiện tại — 27 nhãn, sau khi bổ sung đáp án cho sự cố 7 và 18 (commit 8eaf101). Bản nháp trước đó dùng 25 nhãn (khớp 19/25, sự cố khớp 14/12/9); số mới đồng bộ với `docs/results_v1.md` và báo cáo mục 3.2.

| Gap (phút) | Số sự cố | Sự cố khớp ≥1 nhãn | Nhãn khớp ≥1 sự cố |
|---|---|---|---|
| 2 | 34 | 16 | 21/27 |
| 5 | 30 | 14 | 21/27 |
| 10 | 22 | 11 | 21/27 |

## Nhận xét

- Tỉ lệ nhãn khớp được (21/27) **không đổi** giữa các ngưỡng — việc này do Suricata có bắn cảnh báo hay không (phụ thuộc kỹ thuật tấn công), không phụ thuộc cách group_incidents.py gom nhóm theo thời gian.
- Ngưỡng ảnh hưởng tới **độ phân giải phân tích** theo hai chiều ngược nhau:
  - Ở gap=10, các lượt Hydra tham số khác nhau trong Kiểm thử 9 (cách nhau 1,2 đến ~9,8 phút) bị gộp thành 1 sự cố duy nhất, làm mất khả năng phân biệt từng biến thể tham số khi phân tích/báo cáo (số sự cố còn 22).
  - Ở gap=2, một số đợt tấn công liên tục nhưng có quãng nghỉ ngắn 2–5 phút bị tách thành nhiều sự cố (ví dụ đợt DoS SYN flood có khoảng lặng ~3 phút bị tách làm hai, và cụm truy cập web lặp bị tách), đẩy số sự cố lên 34 — tức tách vụn một đợt thật thành nhiều sự cố giả.
- Vậy gap=2 và gap=5 **không** tương đương: gap=2 tạo thêm 4 sự cố do tách vụn các quãng nghỉ 2–5 phút.

## Kết luận

Chọn **gap = 5 phút** làm giá trị mặc định cho `group_incidents.py` — giữ nguyên cấu hình đang dùng. Ngưỡng này đủ lớn để không tách vụn các đợt có quãng nghỉ ngắn (như gap=2), đồng thời đủ nhỏ để không gộp lẫn các biến thể tham số cách nhau nhiều phút (như gap=10). Các lần rule DoS tái kích hoạt cách nhau vài giây trong Kiểm thử 10 luôn được gộp đúng ở cả ba ngưỡng.

## 6 nhãn không khớp được sự cố nào (ở cả 3 ngưỡng) — do thật sự không có cảnh báo

- Kiểm thử 2: SSH hợp lệ (benign) — không có cảnh báo tấn công nào phát sinh.
- Kiểm thử 6b: SQL Injection boolean-based — Suricata không phát hiện (đã ghi nhận ở Kiểm thử 6).
- Kiểm thử 8.5/8.6/8.7: Nmap chậm (-T2) / UDP / quét toàn bộ cổng — né được detection (đã ghi nhận ở Kiểm thử 8).
- Kiểm thử 9.1: Hydra 1 luồng — né được toàn bộ detection kể cả cảnh báo bất thường giao thức chung (phát hiện mới, đã bổ sung vào Kiểm thử 9).