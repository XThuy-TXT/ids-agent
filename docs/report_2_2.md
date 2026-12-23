# 2.2. Kiến trúc tổng thể

Hệ thống là một chuỗi năm khâu nối với nhau qua file JSON và một CSDL SQLite dùng chung: lab sinh lưu lượng, Suricata ghi cảnh báo, pipeline gom thành sự cố, agent phân tích, dashboard để người vận hành duyệt (Hình 2.1).

![Hình 2.1. Kiến trúc tổng thể hệ thống](img/architecture.png)

**Hình 2.1. Kiến trúc tổng thể hệ thống**

**Bảng 2.2. Các thành phần của hệ thống**

| Thành phần | Vai trò | Đầu vào → đầu ra |
|---|---|---|
| Lab máy ảo | Kali tấn công Ubuntu (SSH, DVWA) trên mạng host-only | Lệnh tấn công → lưu lượng mạng |
| Suricata 8.0.8 | So khớp luật ET Open và `local.rules` | Lưu lượng → `eve.json` |
| Pipeline (mục 2.3) | Lọc cảnh báo, gom theo cặp IP và khoảng nghỉ 5 phút | `eve.json` → sự cố (JSON) |
| CSDL SQLite (mục 2.5) | Nơi các khâu gặp nhau: sự cố, cảnh báo gốc, kết quả phân tích, trạng thái duyệt | — |
| AI agent (mục 2.4) | LLM `gpt-oss-20b` trên Cloudflare Workers AI, tra cứu ATT&CK qua công cụ `lookup_attack` | Sự cố chưa phân tích → kết quả `pending` |
| Bảng tra cứu ATT&CK | 19 kỹ thuật trích từ ATT&CK STIX 20.1 (`agent/techniques.json`) | Mã kỹ thuật → tên, tactic, biện pháp |
| Dashboard (mục 3.4) | Hàng đợi, chi tiết, Xác nhận / Bác bỏ, thống kê | CSDL ↔ người vận hành |

Kiến trúc này có ba đặc điểm chính:

1. **Hai định dạng dữ liệu chung làm ranh giới giữa các module.** Định dạng *sự cố* (pipeline tạo, agent đọc) và định dạng *kết quả agent* (agent tạo, CSDL và dashboard đọc) được cả nhóm chốt trong `docs/schema.md`. Nhờ vậy mỗi thành viên phát triển và kiểm thử module của mình độc lập bằng dữ liệu mẫu, trước khi các module khác hoàn thành.
2. **CSDL là điểm trung tâm thay vì gọi trực tiếp giữa các module.** Pipeline chỉ ghi sự cố, agent chỉ đọc sự cố chưa có kết quả và ghi kết quả, dashboard chỉ đọc và cập nhật trạng thái duyệt. Một khâu lỗi không làm hỏng dữ liệu của khâu khác, và có thể chạy lại riêng từng khâu (ví dụ `pipeline/run_demo.py` bỏ qua sự cố đã phân tích để không tốn hạn mức LLM).
3. **Người vận hành là mắt xích cuối cùng.** Kết quả của agent luôn vào CSDL với trạng thái `pending`; dashboard hiển thị kết luận cùng bằng chứng gốc để người vận hành đối chiếu trước khi xác nhận hoặc bác bỏ.

Kiến trúc này cũng cho phép đánh giá công bằng: cấu hình "chỉ Suricata" (`app/baseline_suricata.py`) xuất kết quả cùng định dạng với agent, nên `app/evaluate.py` chấm cả ba cấu hình trên cùng một bộ sự cố và đáp án.
