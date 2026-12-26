# 2.2. Kiến trúc tổng thể hệ thống

## 2.2.1. Mô hình kiến trúc tổng thể

Suricata ghi cảnh báo vào tệp EVE JSON. Pipeline gom cảnh báo thành sự cố, chuyển cho agent phân tích rồi lưu kết quả vào SQLite. Người vận hành duyệt kết luận trên dashboard (Hình 2.5).

![Hình 2.5. Kiến trúc tổng thể hệ thống](img/architecture.png)

*Hình 2.5. Kiến trúc tổng thể hệ thống*

## 2.2.2. Các thành phần và trách nhiệm

**Bảng 2.13. Các thành phần của hệ thống**

| Thành phần | Vai trò | Đầu vào → đầu ra |
| --- | --- | --- |
| Lab máy ảo | Kali tấn công Ubuntu trên mạng Host-only | Lệnh tấn công → lưu lượng |
| Suricata | So khớp ET Open và local.rules | Lưu lượng → eve.json |
| Pipeline | Lọc cảnh báo, gom theo cặp IP và khoảng nghỉ | eve.json → sự cố |
| SQLite | Nơi các khâu gặp nhau | Sự cố, cảnh báo gốc, kết quả, trạng thái |
| AI agent | LLM phân tích sự cố, gọi công cụ tra cứu | Sự cố → kết quả pending |
| Bảng tra ATT&CK | 19 kỹ thuật và biện pháp trích từ STIX | Mã kỹ thuật → tên, tactic, biện pháp |
| Dashboard | Duyệt sự cố và thống kê | CSDL ↔ người vận hành |

Thiết kế này có ba điểm đáng chú ý:

- Pipeline và agent dùng hai định dạng JSON thống nhất cho sự cố và kết quả phân tích. Nhờ đó, nhóm có thể kiểm thử từng thành phần bằng dữ liệu mẫu.

- Dashboard đọc SQLite nên vẫn hiển thị các sự cố đã lưu khi dịch vụ LLM gián đoạn.

- So sánh công bằng. Cấu hình chỉ Suricata cũng xuất kết quả đúng định dạng của agent, nên cả ba cấu hình được chấm bằng cùng một chương trình.

Mã nguồn được tổ chức theo đúng ranh giới module và phân công của nhóm:

~~~text
ids-agent/
├── lab/        nhật ký tấn công, tạo và ghép nhãn đáp án
├── pipeline/   parse_eve.py, group_incidents.py, run_demo.py
├── agent/      prompt, vòng lặp gọi công cụ, tra cứu ATT&CK, gọi LLM
├── app/        CSDL, bộ nạp dữ liệu, dashboard, đánh giá
├── data/       dữ liệu mẫu, nhãn, bộ giữ lại, kết quả các lần chạy
└── docs/       định dạng dữ liệu, ghi chép thử nghiệm, báo cáo
~~~

## 2.2.3. Biểu đồ hoạt động

Pipeline chỉ phân tích các sự cố chưa có kết quả. Nếu đầu ra vẫn lỗi sau lần thử lại, sự cố giữ trạng thái chưa phân tích, khác với kết luận bình thường (`benign`).

![Hình 2.6. Biểu đồ hoạt động phân tích sự cố](img/tv3_uml_2_06.png)

*Hình 2.6. Biểu đồ hoạt động phân tích sự cố*

Khi chạy lại cùng tệp, pipeline bỏ qua các mã đã có trong `analyses` để tránh gọi mô hình nhiều lần.

Sơ đồ mô tả thời điểm người trực đã sẵn sàng ra quyết định. Hai nhánh đều lưu thời điểm duyệt và không sửa nhãn mà mô hình đã trả về. Nếu người trực chỉ xem rồi rời trang thì không có thao tác ghi.

![Hình 2.7. Biểu đồ hoạt động duyệt kết luận](img/tv3_uml_2_07.png)

*Hình 2.7. Biểu đồ hoạt động duyệt kết luận*

Bác bỏ kết luận không làm thay đổi dự đoán gốc trong `attack_type`. Nếu chưa đủ bằng chứng, người vận hành có thể giữ trạng thái chờ duyệt.

Số đã duyệt bằng tổng số hàng confirmed và rejected. Ví dụ, một xác nhận và một bác bỏ trên 30 kết quả cho tỷ lệ xác nhận 50%, trong khi tiến độ mới đạt 2/30. Việc phân biệt hai mẫu số tránh hiểu nhầm tỷ lệ xác nhận là độ chính xác của agent.

![Hình 2.8. Biểu đồ hoạt động tổng hợp thống kê](img/tv3_uml_2_08.png)

*Hình 2.8. Biểu đồ hoạt động tổng hợp thống kê*

Với từng loại hành vi, trang thống kê cũng tính tỷ lệ trên các hàng đã duyệt của chính loại đó. Một nhóm có nhiều hàng chờ nhưng chưa có xác nhận hoặc bác bỏ vẫn chưa có tỷ lệ để so sánh.

## 2.2.4. Biểu đồ tuần tự

Pipeline chuyển sự cố mới cho agent. Agent gửi ngữ cảnh đến dịch vụ LLM, tra cứu ATT&CK khi cần và kiểm tra đầu ra trước khi trả kết quả cho pipeline.

![Hình 2.9. Biểu đồ tuần tự phân tích có tra cứu](img/tv3_uml_2_09.png)

*Hình 2.9. Biểu đồ tuần tự phân tích có tra cứu*

Ở thông điệp 6, mô hình chỉ yêu cầu gọi công cụ. Agent thực hiện tra cứu tại máy chạy ứng dụng rồi gửi dữ liệu trở lại ở thông điệp 7. Các bước 10 và 11 chỉ diễn ra sau khi kết luận được kiểm tra. Nếu dịch vụ hết hạn mức, luồng không tạo bản ghi giả để thay cho kết quả còn thiếu.

Dashboard lấy kết luận từ hàng đợi và truy vấn cảnh báo gốc theo `incident_id` của sự cố đang mở.

![Hình 2.10. Biểu đồ tuần tự xem chi tiết sự cố](img/tv3_uml_2_10.png)

*Hình 2.10. Biểu đồ tuần tự xem chi tiết sự cố*

Với sự cố #25, `load_data` trả về một kết luận và `load_alerts_for` lấy 14 cảnh báo. Hai truy vấn riêng giúp hàng đợi chỉ hiển thị sự cố một lần.

Dashboard ghi quyết định theo `analysis_id` rồi tải lại hàng đợi. Trang thống kê đọc các quyết định đã lưu trong SQLite.

![Hình 2.11. Biểu đồ tuần tự duyệt và xem thống kê](img/tv3_uml_2_11.png)

*Hình 2.11. Biểu đồ tuần tự duyệt và xem thống kê*

Bộ lọc hàng đợi chỉ thay đổi danh sách đang xem. Trang thống kê vẫn tính tỷ lệ trên toàn bộ kết quả đã duyệt.

## 2.2.5. Biểu đồ trạng thái vòng đời sự cố

Khi chỉ có bản ghi trong `incidents`, sự cố ở trạng thái chưa phân tích. Sau khi nhận kết quả hợp lệ, hệ thống chuyển sang chờ duyệt (`pending`) như Hình 2.12.

![Hình 2.12. Biểu đồ trạng thái vòng đời sự cố](img/tv3_uml_2_12.png)

*Hình 2.12. Biểu đồ trạng thái vòng đời sự cố*

**Bảng 2.14. Quyền chuyển trạng thái sự cố**

| Trạng thái đích | Vai trò có quyền chuyển | Ghi chú |
| --- | --- | --- |
| Chưa phân tích | Pipeline nạp sự cố | Có bản ghi incidents nhưng chưa có kết quả. Lỗi phân tích không tạo nhãn benign. |
| Chờ duyệt (pending) | Bộ nạp kết quả | Ghi kết quả mới hợp lệ. Thời điểm duyệt để trống. |
| Đã xác nhận (confirmed) | Người vận hành | Từ pending, chọn Xác nhận. Hệ thống ghi thời điểm duyệt và giữ nguyên dự đoán. |
| Đã bác bỏ (rejected) | Người vận hành | Từ pending, chọn Bác bỏ. Quyết định này không thay đổi nhãn thực nghiệm. |
| Trở lại chờ duyệt (pending) | Người vận hành | Từ confirmed hoặc rejected, đưa về chờ duyệt. Hệ thống xóa reviewed_at. |

Bảng 2.14 mô tả trách nhiệm trong quy trình một người dùng, không phải cơ chế phân quyền tài khoản. Muốn sửa quyết định, người trực phải đưa kết quả về chờ duyệt trước. Vì có thể duyệt lại nên sự cố không có trạng thái đóng vĩnh viễn.
