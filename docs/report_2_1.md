# 2.1. Yêu cầu hệ thống

Hệ thống phục vụ một người dùng chính: người vận hành giám sát an ninh (SOC). Mục tiêu là biến hàng trăm cảnh báo rời rạc của Suricata thành một danh sách ngắn các sự cố, mỗi sự cố có kết luận của AI kèm bằng chứng và biện pháp xử lý, để người vận hành chỉ còn việc duyệt. Agent chỉ đề xuất; quyết định cuối cùng luôn thuộc về con người.

## 2.1.1. Yêu cầu chức năng

**Bảng 2.1. Yêu cầu chức năng của hệ thống**

| Mã | Yêu cầu | Module đáp ứng |
|---|---|---|
| F1 | Đọc `eve.json`, chỉ giữ bản ghi `event_type = alert`, chuẩn hóa thời gian về giờ Việt Nam | `pipeline/parse_eve.py` |
| F2 | Gom cảnh báo thành sự cố theo cặp (IP nguồn, IP đích), tách đợt khi hai cảnh báo liên tiếp cách nhau quá ngưỡng | `pipeline/group_incidents.py` |
| F3 | Phân tích từng sự cố: loại tấn công, mức độ, mã ATT&CK, giải thích, biện pháp kèm mã M10xx | `agent/analyze_tool.py`, `agent/analyze_batch.py` |
| F4 | Chạy được 2 chế độ agent: không tra cứu và có tra cứu ATT&CK, cùng định dạng đầu ra | `analyze_batch.py --lookup off/on` |
| F5 | Lưu sự cố, cảnh báo gốc và kết quả phân tích; nạp lại không tạo bản ghi trùng | `app/schema.sql`, `load_incidents.py`, `load_alerts.py`, `load_analyses.py` |
| F6 | Kiểm tra kết quả agent trước khi lưu: giá trị hợp lệ, mã kỹ thuật và mã biện pháp có trong bảng tra cứu | `app/load_analyses.py`, `app/mitre.py` |
| F7 | Dashboard: hàng đợi sự cố, chi tiết, bằng chứng, cảnh báo gốc, nút Xác nhận / Bác bỏ, lọc theo trạng thái và mức độ | `app/dashboard.py` |
| F8 | Tự làm mới khi có sự cố mới, làm nổi bật sự cố mức cao đang chờ duyệt | `app/dashboard.py` |
| F9 | Thống kê: số sự cố theo loại, theo mức độ; tỷ lệ xác nhận / bác bỏ; thời gian xử lý trung bình | `app/pages/1_Thong_ke.py` |
| F10 | Chấm nhiều cấu hình với cùng đáp án và cùng chỉ số | `app/evaluate.py`, `app/baseline_suricata.py` |

## 2.1.2. Yêu cầu phi chức năng

- **Con người quyết định:** agent không tự chặn lưu lượng; mọi kết luận vào CSDL với trạng thái `pending` và chỉ thành chính thức khi người vận hành bấm Xác nhận.
- **Kiểm chứng được:** biện pháp đề xuất phải có mã M10xx nằm trong dữ liệu ATT&CK đã tra; mã lạ bị loại khi nạp hoặc được đánh dấu trên dashboard.
- **An toàn khi hiển thị:** tên luật, URL, User-Agent trong log do kẻ tấn công kiểm soát, nên mọi chuỗi đưa vào HTML của dashboard đều được escape.
- **Bảo mật khóa API:** khóa Cloudflare chỉ nằm trong `.env`, bị chặn bởi `.gitignore`.
- **Chi phí và hạn mức:** chạy được trên gói miễn phí của Cloudflare Workers AI; agent chỉ phân tích sự cố chưa có kết quả và dừng an toàn khi hết hạn mức (lỗi 429).
- **Thời gian phản hồi:** mục tiêu dưới 5 giây cho mỗi sự cố ở chế độ có tra cứu (thực tế trung bình 2,1 giây, mục 3.5.2).
- **Dựng lại được:** cài đặt bằng `requirements.txt`, các lệnh chạy ghi trong `README.md`; có chế độ demo phát lại không cần lab và mạng (`app/demo_replay.py`).
