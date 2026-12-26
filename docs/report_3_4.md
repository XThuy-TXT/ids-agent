# 3.4. Xây dựng dashboard

Dashboard dùng Streamlit 1.50 và đọc trực tiếp SQLite. Người vận hành có thể duyệt kết quả đã lưu mà không cần gọi LLM. Chạy ứng dụng bằng `python -m streamlit run app/dashboard.py`.

## 3.4.1. Bố cục trang duyệt sự cố

Trang chia thành ba vùng (Hình 3.9):

- **Đầu trang** hiển thị tiến độ, số sự cố chờ duyệt, số mức cao đang chờ, số đã xác nhận và số đã bác bỏ.
- **Cột trái** xếp sự cố chờ duyệt trước, tiếp đến là chưa phân tích và đã duyệt. Trong mỗi nhóm, mức cao và sự cố mới được ưu tiên.
- **Cột phải** hiển thị cặp IP, cổng, thời gian, kết luận, bằng chứng và biện pháp đề xuất. Người vận hành có thể xác nhận hoặc bác bỏ tại đây.

![Trang duyệt sự cố #28 với 27 cảnh báo và mức độ cao](img/tv3_duyet_28.png)

*Hình 3.9. Trang duyệt sự cố #28 với 27 cảnh báo và mức độ cao*

Chọn Chờ duyệt và mức Cao hoặc nhập #28 để mở sự cố trong Hình 3.9. Người vận hành có thể kiểm tra 27 cảnh báo gốc và nhấp vào mã T1499.001 để xem mô tả trên ATT&CK.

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

Trang `1_Thong_ke.py` tổng hợp số sự cố, kết quả phân tích, tỷ lệ duyệt và thời gian xử lý trung bình. Biểu đồ phân nhóm theo loại, mức độ và giờ bắt đầu.

Trong Hình 3.14, người vận hành xác nhận #26, #28, #30 và bác bỏ #16, #17. Tiến độ đạt 5/30 (16,7%). Trong năm kết quả đã duyệt, 60% được xác nhận và 40% bị bác bỏ. Hai tỷ lệ này không đo độ chính xác của mô hình.

![Thống kê sau khi xác nhận ba và bác bỏ hai kết luận](img/tv3_thong_ke.png)

*Hình 3.14. Thống kê sau khi xác nhận ba và bác bỏ hai kết luận*

## 3.4.4. Demo phát lại

`app/demo_replay.py` tạo lại cơ sở dữ liệu từ 30 sự cố và 202 cảnh báo đã lưu. Chạy trên bản sao để giữ các quyết định cũ. Tùy chọn `--hold 26,28,30 --every 20` nạp lần lượt ba sự cố cách nhau 20 giây mà không gọi LLM. Xem `docs/demo_script.md`.
