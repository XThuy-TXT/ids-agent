# Ghi chú pipeline: chọn ngưỡng gap cho group_incidents.py

## Thử nghiệm (Tuần 3, Ngày 5)

So sánh 3 ngưỡng gap (2 / 5 / 10 phút) trên cùng bộ dữ liệu 202 cảnh báo (`alerts_tmp.csv`, xuất từ `data/sample/eve_sample.json`), đối chiếu với 25 nhãn ground truth (`data/labels_lab.json`) bằng `lab/match_labels.py`.

| Gap (phút) | Số sự cố | Sự cố khớp ≥1 nhãn | Nhãn khớp ≥1 sự cố |
|---|---|---|---|
| 2 | 34 | 14 | 19/25 |
| 5 | 30 | 12 | 19/25 |
| 10 | 22 | 9 | 19/25 |

## Nhận xét

- Tỉ lệ nhãn khớp được (19/25) **không đổi** giữa các ngưỡng — việc này do Suricata có bắn cảnh báo hay không (phụ thuộc kỹ thuật tấn công), không phụ thuộc cách group_incidents.py gom nhóm theo thời gian.
- Ngưỡng ảnh hưởng tới **độ phân giải phân tích**: ở gap=10, các lượt Hydra tham số khác nhau trong Kiểm thử 9 (lượt 2, 3, 5, 4 — cách nhau 1,2 đến ~9,8 phút) bị gộp thành 1 sự cố duy nhất, làm mất khả năng phân biệt từng biến thể tham số khi phân tích/báo cáo.
- Gap=2 và gap=5 cho kết quả gần tương đương trên bộ dữ liệu này (không có ranh giới tự nhiên nào rơi vào khoảng 2–5 phút giữa các lượt test).

## Kết luận

Chọn **gap = 5 phút** làm giá trị mặc định cho `group_incidents.py` — giữ nguyên cấu hình đang dùng. Ngưỡng này tách đủ rõ các lượt kiểm thử có tham số khác nhau, đồng thời không tách vụn các cụm cảnh báo thuộc cùng 1 đợt tấn công liên tục (ví dụ các lần rule DoS tái kích hoạt cách nhau vài giây trong Kiểm thử 10 luôn được gộp đúng).

## 6 nhãn không khớp được sự cố nào (ở cả 3 ngưỡng) — do thật sự không có cảnh báo

- Kiểm thử 2: SSH hợp lệ (benign) — không có cảnh báo tấn công nào phát sinh.
- Kiểm thử 6b: SQL Injection boolean-based — Suricata không phát hiện (đã ghi nhận ở Kiểm thử 6).
- Kiểm thử 8.5/8.6/8.7: Nmap chậm (-T2) / UDP / quét toàn bộ cổng — né được detection (đã ghi nhận ở Kiểm thử 8).
- Kiểm thử 9.1: Hydra 1 luồng — né được toàn bộ detection kể cả cảnh báo bất thường giao thức chung (phát hiện mới, đã bổ sung vào Kiểm thử 9).