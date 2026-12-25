# 3.2. Cài đặt module tiền xử lý và gom sự cố

Module được cài đặt bằng Python, sử dụng pandas để xử lý dữ liệu bảng. Hàm `read_alerts()` đọc file EVE JSON, bỏ qua các dòng không parse được dưới dạng JSON hợp lệ và in cảnh báo số dòng bị bỏ qua để tiện kiểm tra chất lượng dữ liệu đầu vào; chỉ giữ lại các bản ghi `event_type = "alert"`, loại bỏ các loại sự kiện khác (flow, http, dns...) không cần thiết cho việc phát hiện tấn công.

Hàm `group_incidents()` nhận một ngưỡng gap (phút) làm tham số cấu hình. Để chọn giá trị mặc định, nhóm đã thử nghiệm định lượng 3 phương án (2 / 5 / 10 phút) trên cùng bộ dữ liệu 202 cảnh báo, đối chiếu với 27 nhãn ground truth:

| Ngưỡng gap (phút) | Số sự cố tạo ra | Sự cố khớp ≥1 nhãn | Nhãn khớp ≥1 sự cố |
|---|---|---|---|
| 2 | 34 | 16 | 21/27 |
| 5 | 30 | 14 | 21/27 |
| 10 | 22 | 11 | 21/27 |

Kết quả cho thấy tỉ lệ nhãn khớp được (21/27) không đổi giữa các ngưỡng, vì việc một cảnh báo có được sinh ra hay không phụ thuộc vào khả năng phát hiện của Suricata (trình bày ở mục 3.1), không phụ thuộc cách gộp cảnh báo theo thời gian. Tuy nhiên ngưỡng ảnh hưởng trực tiếp tới **độ phân giải phân tích**, và ảnh hưởng theo hai chiều ngược nhau:

- Ở ngưỡng **10 phút**, nhiều lượt Hydra với tham số khác nhau (cách nhau từ 1,2 đến gần 10 phút) bị gộp lẫn vào một sự cố duy nhất, làm mất khả năng phân biệt từng biến thể tấn công khi agent phân tích — số sự cố tụt còn 22.
- Ở ngưỡng **2 phút**, ngược lại, một đợt tấn công liên tục nhưng có quãng nghỉ ngắn 2–5 phút bị tách thành nhiều sự cố (ví dụ đợt DoS SYN flood có khoảng lặng ~3 phút bị tách làm hai, và cụm truy cập web lặp bị tách) — đẩy số sự cố lên 34, tức tách vụn một đợt thật thành nhiều sự cố giả.

Nhóm chọn **gap = 5 phút** làm giá trị mặc định, cân bằng giữa hai yêu cầu trên.

6 trong số 27 nhãn không khớp được với sự cố nào ở cả 3 ngưỡng; nhóm xác nhận đây đều là trường hợp Suricata thực sự không sinh cảnh báo nào (SSH hợp lệ, SQL Injection boolean-based, Nmap quét chậm / UDP / toàn dải cổng, Hydra 1 luồng) — tức là hạn chế của Suricata, không phải lỗi của module gộp sự cố.

Module hoàn chỉnh sau đó được tích hợp làm 2 bước đầu trong pipeline tự động `run_demo.py`: đọc log → gom sự cố → nạp cơ sở dữ liệu → agent phân tích, chạy được bằng một lệnh duy nhất và đã kiểm thử thành công trên dữ liệu mẫu (202 cảnh báo → 30 sự cố, nạp và hiển thị đầy đủ trên dashboard).