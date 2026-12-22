# 2.3. Thiết kế module tiền xử lý và gom sự cố

Module tiền xử lý nhận đầu vào là file log EVE JSON do Suricata sinh ra và tạo đầu ra là danh sách "sự cố" (incident) — mỗi sự cố là một chuỗi cảnh báo liên quan đến cùng một cặp địa chỉ IP nguồn/đích trong một khoảng thời gian liên tục, thay vì hàng trăm, hàng nghìn dòng cảnh báo rời rạc. Thiết kế này nhằm giảm số lượng đơn vị mà AI agent cần phân tích (agent phân tích theo sự cố, không phân tích theo từng cảnh báo), đồng thời giữ được bối cảnh của một đợt tấn công (một sự cố có thể gồm nhiều cảnh báo khác loại nhau nhưng cùng một kỹ thuật tấn công).

Module gồm 2 thành phần chính:

- **Đọc và chuẩn hoá cảnh báo** (`parse_eve.py`): đọc file EVE JSON theo từng dòng, bỏ qua các dòng không hợp lệ (ghi cảnh báo số dòng bị bỏ qua), chỉ giữ lại các bản ghi có `event_type = "alert"`. Mỗi cảnh báo được chuẩn hoá thành một dòng dữ liệu dạng bảng (pandas DataFrame) gồm: thời điểm (chuyển về múi giờ Asia/Ho_Chi_Minh), IP/cổng nguồn, IP/cổng đích, giao thức, mã luật (signature_id), nội dung luật, loại (category) và mức độ nghiêm trọng theo Suricata.
- **Gom cảnh báo thành sự cố** (`group_incidents.py`): nhóm các cảnh báo theo cặp (IP nguồn, IP đích); trong cùng một cặp IP, hai cảnh báo liên tiếp được gộp vào cùng một sự cố nếu khoảng cách thời gian giữa chúng không vượt quá một ngưỡng gap cấu hình được (mặc định 5 phút). Mỗi sự cố được xuất ra gồm: IP nguồn/đích, thời điểm bắt đầu/kết thúc, tổng số cảnh báo, tập hợp các loại luật đã kích hoạt, tập hợp cổng đích liên quan.

Ngưỡng gap là tham số thiết kế quan trọng nhất của module: ngưỡng quá nhỏ sẽ tách một đợt tấn công liên tục thành nhiều sự cố giả; ngưỡng quá lớn sẽ gộp nhiều đợt kiểm thử độc lập (ví dụ các lượt Hydra với tham số khác nhau) thành một sự cố duy nhất, làm mất khả năng phân biệt. Căn cứ lựa chọn giá trị cụ thể (gap = 5 phút) dựa trên so sánh định lượng nhiều phương án, trình bày ở mục 3.2.

Đầu ra của module là file JSON danh sách sự cố, được các module phía sau (nạp cơ sở dữ liệu, agent phân tích) sử dụng trực tiếp làm đầu vào, tạo thành một pipeline xử lý tuần tự: đọc log → gom sự cố → nạp CSDL → agent phân tích.
