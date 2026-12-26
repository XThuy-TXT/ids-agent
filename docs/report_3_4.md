# 3.4. Xây dựng dashboard

Dashboard được xây dựng bằng Streamlit 1.50 (`app/dashboard.py`, trang phụ `app/pages/1_Thong_ke.py`) và phục vụ một việc chính: người vận hành duyệt kết luận của AI agent. Trang đọc trực tiếp CSDL SQLite (mục 2.5), không gọi LLM, nên mở và thao tác tức thời. Lệnh chạy: `python -m streamlit run app/dashboard.py`.

## 3.4.1. Bố cục trang duyệt sự cố

Trang chia thành ba vùng (Hình 3.9):

- **Đầu trang:** bốn ô chỉ số – số sự cố chờ duyệt, số sự cố mức cao chờ duyệt (ô chuyển đỏ khi khác 0), đã xác nhận, đã bác bỏ – cùng thanh tiến độ duyệt, liên kết sang trang Thống kê và công tắc "Tự làm mới mỗi 15 giây".
- **Cột trái – hàng đợi sự cố:** sự cố chờ duyệt xếp trước, rồi tới sự cố chưa phân tích, cuối cùng là sự cố đã duyệt; trong mỗi nhóm, mức cao xếp trước rồi tới sự cố mới nhất. Có bộ lọc theo trạng thái (Chờ duyệt / Đã duyệt / Tất cả), theo mức độ, và ô tìm theo IP, loại tấn công hoặc mã sự cố.
- **Cột phải – chi tiết sự cố:** đường đi IP nguồn → IP đích và cổng; số cảnh báo, thời lượng; kết luận của AI (loại tấn công, mức độ, giải thích, model, thời gian xử lý) kèm mã kỹ thuật ATT&CK có liên kết tới `attack.mitre.org`; khối quyết định; bằng chứng từ Suricata; bảng cảnh báo gốc; danh sách biện pháp giảm thiểu.

![Trang duyệt sự cố #28 với 27 cảnh báo và mức độ cao](img/tv3_duyet_28.png)

*Hình 3.9. Trang duyệt sự cố #28 với 27 cảnh báo và mức độ cao*

Để tìm sự cố trong Hình 3.9, người vận hành chọn nhóm Chờ duyệt, lọc mức Cao hoặc nhập #28. Khi chọn hàng tương ứng, giao diện hiển thị 27 cảnh báo và mã T1499.001. Liên kết trên mã kỹ thuật mở trang ATT&CK để người trực kiểm tra mô tả trước khi quyết định.

## 3.4.2. Các chức năng chính

**Chức năng của dashboard và cách cài đặt**

| Chức năng | Cách cài đặt |
|---|---|
| Xác nhận / Bác bỏ kết luận | Hai nút gọi `set_status()`, ghi `status` và `reviewed_at = datetime('now','localtime')` vào bảng `analyses`; nút "Đưa về chờ duyệt" xóa `reviewed_at`. Sau khi duyệt, trang tự chuyển sang sự cố chờ duyệt tiếp theo |
| Tự làm mới | `st.fragment(run_every=15)` đọc "dấu vân tay" của CSDL (số và mã lớn nhất của sự cố và kết quả, thời điểm tạo và duyệt gần nhất); chỉ khi dấu vân tay đổi mới tải lại cả trang, nên người dùng không bị gián đoạn khi không có gì mới |
| Đánh dấu sự cố mới và mức cao | Sự cố xuất hiện sau lần tải đầu có nhãn **Mới** và thông báo (`st.toast`) cho tới khi được mở xem; sự cố mức cao đang chờ duyệt có nền đỏ trong hàng đợi |
| Cảnh báo gốc | Bảng `alerts` (nạp bằng `app/load_alerts.py`) hiển thị từng cảnh báo: thời điểm, luật, SID, mức Suricata, giao thức, nguồn, đích |
| Biện pháp có kiểm chứng | Mỗi mã M10xx hiện tên và liên kết tới trang ATT&CK; mã không có trong bảng tra cứu được đánh dấu để người vận hành kiểm tra lại |
| Chia sẻ đường dẫn | Mã sự cố đang xem nằm trên URL (`?id=28`), gửi cho đồng nghiệp là mở đúng sự cố |
| An toàn hiển thị | Mọi chuỗi lấy từ log (tên luật, URL, User-Agent) đều qua `html.escape()` trước khi đưa vào HTML |

![Bằng chứng và cảnh báo gốc của sự cố #26](img/tv3_canh_bao_26.png)

*Hình 3.10. Bằng chứng và cảnh báo gốc của sự cố #26*

Người trực mở các cảnh báo gốc để đối chiếu tên luật và cổng trước khi đọc biện pháp của agent. Các mã M1036, M1032 và M1027 liên kết tới tài liệu ATT&CK tương ứng.

![Biện pháp giảm thiểu và liên kết ATT&CK của sự cố #26](img/tv3_attck_26.png)

*Hình 3.11. Biện pháp giảm thiểu và liên kết ATT&CK của sự cố #26*

Khi chọn Xác nhận hoặc Bác bỏ, ứng dụng lưu quyết định và thời điểm duyệt. Để tìm lại kết quả, chọn nhóm Đã duyệt hoặc Tất cả. Nếu quyết định nhầm, đưa sự cố về chờ duyệt trước khi chọn lại.

![Sự cố #28 sau khi xác nhận](img/tv3_xac_nhan_28.png)

*Hình 3.12. Sự cố #28 sau khi xác nhận*

Khi phát lại dữ liệu, bộ đếm tăng lên 29 sau khi #28 xuất hiện. Nhãn Mới giúp người trực nhận ra sự cố vừa được nạp.

![Hàng đợi khi #28 vừa xuất hiện trong chế độ phát lại](img/tv3_moi_28.png)

*Hình 3.13. Hàng đợi khi #28 vừa xuất hiện trong chế độ phát lại*

## 3.4.3. Trang Thống kê

Trang `1_Thong_ke.py` tổng hợp toàn bộ CSDL: tổng số sự cố, số đã phân tích, tỷ lệ xác nhận và bác bỏ, thời gian xử lý trung bình (`st.metric`); biểu đồ số sự cố theo loại tấn công và trạng thái, theo mức độ, theo giờ bắt đầu (`st.bar_chart`).

Trong Hình 3.14, người trực xác nhận #26, #28, #30 và bác bỏ #16, #17. Tiến độ duyệt là 5/30, tương ứng 16,7%. Hai tỷ lệ trên trang Thống kê chỉ xét năm kết quả đã duyệt, nên tỷ lệ xác nhận là 3/5 (60%) và tỷ lệ bác bỏ là 2/5 (40%). Các tỷ lệ này mô tả thao tác duyệt thử, không dùng để chấm độ chính xác của mô hình.

![Thống kê sau khi xác nhận ba và bác bỏ hai kết luận](img/tv3_thong_ke.png)

*Hình 3.14. Thống kê sau khi xác nhận ba và bác bỏ hai kết luận*

## 3.4.4. Demo phát lại

Để buổi bảo vệ không phụ thuộc vào lab, mạng và hạn mức LLM, `app/demo_replay.py` tạo lại CSDL sạch từ dữ liệu thật của lab (30 sự cố, 202 cảnh báo gốc, kết quả agent Lần 4). Chế độ `--hold 26,28,30 --every 20` giữ lại ba sự cố rồi đưa vào từng sự cố một sau mỗi 20 giây, như thể pipeline vừa phát hiện. Nhờ đó vẫn trình diễn được tính năng tự làm mới, nhãn Mới và tô đỏ sự cố mức cao mà không gọi LLM. Kịch bản bấm khoảng 5 phút nằm trong `docs/demo_script.md`.
