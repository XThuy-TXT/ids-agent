# 2.2. Kiến trúc tổng thể hệ thống

## 2.2.1. Mô hình kiến trúc tổng thể

Hệ thống là một chuỗi các khâu nối với nhau qua tệp JSON và một CSDL SQLite dùng chung (Hình 2.5). Lab sinh lưu lượng, Suricata ghi cảnh báo, pipeline gom thành sự cố, agent phân tích và dashboard trình bày kết quả cho người vận hành.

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

- Hai định dạng dữ liệu chung làm ranh giới giữa các module. Định dạng sự cố do pipeline tạo và định dạng kết quả do agent tạo được chốt từ đầu, nên mỗi thành viên phát triển và kiểm thử độc lập bằng dữ liệu mẫu.

- SQLite là nơi trao đổi dữ liệu giữa tiến trình xử lý và dashboard. Pipeline gọi các hàm nạp và phân tích theo thứ tự. Dashboard đọc dữ liệu đã ghi, nên vẫn mở được các sự cố trước đó khi dịch vụ LLM gián đoạn.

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

Sau khi gom, pipeline chỉ gọi agent đối với sự cố chưa có kết quả. Nếu kiểm tra đầu ra thất bại sau lần thử lại, sự cố vẫn tồn tại để người vận hành có thể xử lý tiếp. Trường hợp này khác với một kết luận benign hợp lệ.

![Hình 2.6. Biểu đồ hoạt động phân tích sự cố](img/tv3_uml_2_06.png)

*Hình 2.6. Biểu đồ hoạt động phân tích sự cố*

Ví dụ, nếu một sự cố đã được nạp nhưng dịch vụ LLM chưa trả về kết quả hợp lệ, lần chạy sau vẫn có thể chọn lại mã này. Nếu đã có một hàng trong analyses, chương trình bỏ qua lượt phân tích mới. Cách kiểm tra theo mã giúp hạn chế gọi lại dịch vụ khi chạy lại cùng tệp.

Sơ đồ mô tả thời điểm người trực đã sẵn sàng ra quyết định. Hai nhánh đều lưu thời điểm duyệt và không sửa nhãn mà mô hình đã trả về. Nếu người trực chỉ xem rồi rời trang thì không có thao tác ghi.

![Hình 2.7. Biểu đồ hoạt động duyệt kết luận](img/tv3_uml_2_07.png)

*Hình 2.7. Biểu đồ hoạt động duyệt kết luận*

Khi người trực bác bỏ một nhận định, trường attack_type vẫn chứa dự đoán ban đầu. Việc giữ lại dữ liệu này cho phép phân biệt lỗi phân loại với một cảnh báo thực sự bình thường. Nếu chưa đủ bằng chứng để ra quyết định, người dùng có thể rời trang mà không ghi trạng thái mới.

Số đã duyệt bằng tổng số hàng confirmed và rejected. Ví dụ, một xác nhận và một bác bỏ trên 30 kết quả cho tỷ lệ xác nhận 50%, trong khi tiến độ mới đạt 2/30. Việc phân biệt hai mẫu số tránh hiểu nhầm tỷ lệ xác nhận là độ chính xác của agent.

![Hình 2.8. Biểu đồ hoạt động tổng hợp thống kê](img/tv3_uml_2_08.png)

*Hình 2.8. Biểu đồ hoạt động tổng hợp thống kê*

Với từng loại hành vi, trang thống kê cũng tính tỷ lệ trên các hàng đã duyệt của chính loại đó. Một nhóm có nhiều hàng chờ nhưng chưa có xác nhận hoặc bác bỏ vẫn chưa có tỷ lệ để so sánh.

## 2.2.4. Biểu đồ tuần tự

Sau khi nạp sự cố, pipeline kiểm tra mã nào đã có phân tích. Với một sự cố mới, agent gửi ngữ cảnh cho dịch vụ LLM và tự thực hiện yêu cầu tra cứu trên dữ liệu cục bộ. Pipeline nhận kết quả đã kiểm tra và gọi bộ nạp để ghi vào SQLite.

![Hình 2.9. Biểu đồ tuần tự phân tích có tra cứu](img/tv3_uml_2_09.png)

*Hình 2.9. Biểu đồ tuần tự phân tích có tra cứu*

Ở thông điệp 6, mô hình chỉ yêu cầu gọi công cụ. Agent thực hiện tra cứu tại máy chạy ứng dụng rồi gửi dữ liệu trở lại ở thông điệp 7. Các bước 10 và 11 chỉ diễn ra sau khi kết luận được kiểm tra. Nếu dịch vụ hết hạn mức, luồng không tạo bản ghi giả để thay cho kết quả còn thiếu.

Kết luận nằm trong dữ liệu hàng đợi đã tải. Khi người trực chọn một hàng, dashboard dùng incident_id để đọc các cảnh báo theo thời gian rồi đưa dữ liệu vào vùng chi tiết. Vùng này là thành phần giao diện trong cùng ứng dụng Streamlit.

![Hình 2.10. Biểu đồ tuần tự xem chi tiết sự cố](img/tv3_uml_2_10.png)

*Hình 2.10. Biểu đồ tuần tự xem chi tiết sự cố*

Ví dụ, khi mở sự cố số 25 trong bộ dữ liệu lab, giao diện trình bày một kết luận và 14 cảnh báo gốc. Việc đọc riêng hai tập dữ liệu giúp tránh lặp lại kết luận 14 lần trong hàng đợi. Hai hàm load_data và load_alerts_for đều chạy trong dashboard.

Dashboard ghi quyết định theo analysis_id và hoàn tất giao dịch trước khi tải lại danh sách. Khi người trực mở trang thống kê, trang này truy vấn lại cơ sở dữ liệu. Hai màn hình có thể đối chiếu với nhau mà không cần gọi lại agent.

![Hình 2.11. Biểu đồ tuần tự duyệt và xem thống kê](img/tv3_uml_2_11.png)

*Hình 2.11. Biểu đồ tuần tự duyệt và xem thống kê*

Lệnh cập nhật dùng analysis_id để tác động đúng hàng kết quả. Khi người dùng mở trang thống kê, truy vấn mới đọc trạng thái đã lưu. Do đó, thao tác đổi bộ lọc trên hàng đợi không thay đổi mẫu số thống kê của toàn bộ cơ sở dữ liệu.

## 2.2.5. Biểu đồ trạng thái vòng đời sự cố

Vòng đời bắt đầu khi pipeline lưu sự cố vào incidents. Nếu chưa có hàng tương ứng trong analyses, giao diện hiển thị “Chưa phân tích”. Khi nạp thành công kết quả mới, hệ thống chuyển sang chờ duyệt. Hình 2.12 mô tả các đường chuyển trong quá trình vận hành thông thường.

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
