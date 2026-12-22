# 1.1. Giới thiệu đề tài

## 1.1.1. Lý do chọn đề tài

Các hệ thống phát hiện và ngăn chặn xâm nhập (IDS/IPS) như Suricata đóng vai trò quan trọng trong giám sát an ninh mạng, nhưng sinh ra khối lượng cảnh báo rất lớn, trong đó lẫn nhiều cảnh báo giả, trong khi một số hành vi tấn công lại không được phát hiện. Người vận hành phải đọc từng cảnh báo, tự xác định loại tấn công và tra cứu biện pháp xử lý, dẫn đến quá tải và chậm phản ứng trước sự cố. Sự phát triển của các mô hình ngôn ngữ lớn (LLM) mở ra khả năng xây dựng AI agent có thể đọc hiểu cảnh báo, suy luận về hành vi tấn công và sử dụng công cụ để tra cứu các cơ sở tri thức chuẩn như MITRE ATT&CK, từ đó giảm tải cho người vận hành và nâng cao hiệu quả giám sát.

## 1.1.2. Mục tiêu nghiên cứu

- Xây dựng môi trường thực nghiệm mạng cô lập, mô phỏng các kịch bản tấn công phổ biến và thu thập log cảnh báo của Suricata có gán nhãn.
- Xây dựng module tiền xử lý, gom các cảnh báo rời rạc thành sự cố theo địa chỉ IP và khoảng thời gian.
- Xây dựng AI agent theo mô hình Perception – Reasoning – Action, sử dụng LLM kết hợp công cụ tra cứu dữ liệu MITRE ATT&CK để xác định loại tấn công, mức độ nghiêm trọng, mã kỹ thuật ATT&CK và đề xuất biện pháp giảm thiểu.
- Xây dựng dashboard hiển thị sự cố, cho phép người vận hành xác nhận hoặc bác bỏ đề xuất của agent.
- Đánh giá định lượng hiệu quả của agent so với việc chỉ sử dụng Suricata.

## 1.1.3. Đối tượng và phạm vi nghiên cứu

Đối tượng nghiên cứu gồm hệ thống Suricata và định dạng log EVE JSON; khung tri thức MITRE ATT&CK; mô hình ngôn ngữ lớn và kiến trúc AI agent có sử dụng công cụ (tool calling); cùng các kỹ thuật tấn công mạng phổ biến: quét cổng, dò mật khẩu, tấn công ứng dụng web và từ chối dịch vụ.

Phạm vi kịch bản tấn công của đề tài gồm 4 nhóm, tương ứng 4 kỹ thuật MITRE ATT&CK: quét cổng (T1046), dò mật khẩu SSH bằng brute force (T1110), tấn công SQL Injection trên ứng dụng web (T1190) và tấn công từ chối dịch vụ dạng SYN Flood (T1499.001). Môi trường thực nghiệm là lab máy ảo cô lập (VirtualBox, mạng Host-only) gồm máy tấn công Kali Linux và máy nạn nhân Ubuntu Server (chạy SSH, DVWA và Suricata); agent chỉ đưa ra đề xuất phân tích, không tự động ngăn chặn lưu lượng.

## 1.1.4. Phương pháp tiếp cận

Đề tài tiếp cận theo hướng thực nghiệm: dựng lab mạng cô lập để tạo dữ liệu tấn công có kiểm soát, thay vì chỉ dùng bộ dữ liệu công khai có sẵn. Với mỗi loại tấn công, nhóm thực hiện nhiều biến thể khác nhau về công cụ, tham số và tốc độ (ví dụ Nmap với 7 kỹ thuật/tốc độ quét khác nhau, Hydra với 5 cấu hình số luồng/tài khoản khác nhau) nhằm xác định ranh giới phát hiện của bộ luật Suricata mặc định, trước khi bổ sung luật tùy chỉnh cho các trường hợp luật mặc định bỏ sót (như DoS SYN Flood). Mỗi lần kiểm thử được ghi nhận thời gian, địa chỉ IP và kết quả vào bảng nhãn đối chiếu thủ công, dùng làm căn cứ đánh giá định lượng ở chương 3. Các quyết định thiết kế kỹ thuật (như ngưỡng thời gian gộp sự cố) được lựa chọn bằng cách so sánh định lượng nhiều phương án trên cùng bộ dữ liệu, thay vì chọn theo kinh nghiệm chủ quan.
