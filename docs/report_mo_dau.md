# LỜI NÓI ĐẦU

Các hệ thống phát hiện xâm nhập như Suricata là "tai mắt" của người làm giám sát an ninh mạng, nhưng chúng sinh ra quá nhiều cảnh báo để con người đọc hết, trong đó phần lớn là nhiễu. Báo cáo này trình bày quá trình nhóm xây dựng một AI agent hỗ trợ người vận hành: agent đọc các sự cố đã được gom từ log Suricata, dùng mô hình ngôn ngữ lớn để xác định loại tấn công, gán mã kỹ thuật MITRE ATT&CK và đề xuất biện pháp giảm thiểu lấy từ dữ liệu ATT&CK chính thức, còn người vận hành là người xác nhận hoặc bác bỏ cuối cùng.

Nhóm xin chân thành cảm ơn TS. Lê Anh Tiến, Khoa Công nghệ thông tin, Học viện Kỹ thuật Mật mã, đã tận tình hướng dẫn và góp ý định hướng cho đề tài, trong đó có góp ý thay kỹ thuật RAG bằng tra cứu tri thức có cấu trúc. Do thời gian và kinh nghiệm còn hạn chế, báo cáo khó tránh khỏi thiếu sót; nhóm rất mong nhận được ý kiến đóng góp của thầy cô và các bạn.

Hà Nội, tháng 12 năm 2026

Nhóm sinh viên thực hiện: Trịnh Trung Kiên, Đỗ Anh Tú, Trần Xuân Thủy

# TÓM TẮT

Đề tài xây dựng một AI agent hỗ trợ phân tích cảnh báo của hệ thống phát hiện xâm nhập Suricata và gắn kết quả với khung MITRE ATT&CK. Hệ thống gồm năm khâu: lab máy ảo cô lập (Kali Linux tấn công Ubuntu chạy SSH và DVWA) với 12 kịch bản kiểm thử quét cổng, dò mật khẩu SSH, tấn công web và từ chối dịch vụ; Suricata 8.0.8 với bộ luật ET Open; pipeline Python/pandas gom cảnh báo thành sự cố theo cặp IP và khoảng nghỉ 5 phút; AI agent dùng mô hình `gpt-oss-20b` trên Cloudflare Workers AI, tra cứu 19 kỹ thuật ATT&CK qua công cụ (tool calling) thay cho RAG; CSDL SQLite và dashboard Streamlit để người vận hành xác nhận hoặc bác bỏ kết luận.

Trên 30 sự cố thu từ lab, so với cấu hình chỉ dùng Suricata, agent có tra cứu ATT&CK nâng tỷ lệ phân loại đúng từ 57% lên 86%, gán đúng mã ATT&CK 85% so với 54%, và giảm cảnh báo giả 88% (từ 17 xuống 2 trên 17 sự cố bình thường), với thời gian trung bình 2,1 giây mỗi sự cố. So với agent không tra cứu, việc tra cứu loại bỏ hoàn toàn các mã ATT&CK do mô hình tự bịa ra. Thực nghiệm cũng cho thấy giới hạn chung: những tấn công không sinh cảnh báo Suricata (quét chậm, brute force một luồng, SQL injection time-based) thì agent cũng không thể nhận ra.

Trên bộ kiểm thử giữ lại gồm 24 sự cố mà prompt chưa từng được chỉnh theo, agent có tra cứu gán đúng 87% mã ATT&CK và phân loại đúng trung bình 86%, so với 60% và 75% của luật từ khóa.

**Từ khóa:** IDS/IPS, Suricata, MITRE ATT&CK, mô hình ngôn ngữ lớn, AI agent, tool calling.

# MỞ ĐẦU

## 1. Tính cấp thiết của đề tài

Các hệ thống IDS/IPS sinh ra khối lượng cảnh báo rất lớn. Ngay trong lab của nhóm, một đợt SYN flood đã tạo khoảng 170.000 cảnh báo bất thường giao thức chỉ trong vài chục giây, trong khi nhiều kiểu tấn công thật lại không sinh cảnh báo nào. Với mỗi cụm cảnh báo, người vận hành phải tự xác định loại tấn công, mức độ nghiêm trọng và tra cứu biện pháp xử lý, dẫn tới quá tải và chậm phản ứng. Mô hình ngôn ngữ lớn có thể đọc hiểu tên luật và ngữ cảnh của cảnh báo, nhưng dễ "bịa" mã kỹ thuật hoặc biện pháp không có thật. Vì vậy cần một AI agent kết hợp khả năng suy luận của mô hình với tra cứu tri thức ATT&CK có kiểm chứng, đồng thời giữ người vận hành ở vị trí quyết định.

## 2. Mục tiêu nghiên cứu

- Xây dựng lab thực nghiệm cô lập, mô phỏng 4 loại tấn công phổ biến cùng lưu lượng bình thường và thu log Suricata có gán nhãn.
- Xây dựng module gom cảnh báo rời rạc thành sự cố theo địa chỉ IP và khoảng thời gian.
- Xây dựng AI agent theo mô hình Perception – Reasoning – Action, xác định loại tấn công, mức độ, mã ATT&CK và đề xuất biện pháp giảm thiểu lấy từ dữ liệu ATT&CK.
- Xây dựng dashboard để người vận hành xác nhận hoặc bác bỏ đề xuất của agent.
- Đánh giá định lượng 3 cấu hình: chỉ Suricata, agent không tra cứu, agent có tra cứu ATT&CK.

## 3. Đối tượng và phạm vi nghiên cứu

**Đối tượng:** hệ thống Suricata và log EVE JSON; khung MITRE ATT&CK ở định dạng STIX; mô hình ngôn ngữ lớn và kiến trúc agent có tool calling.

**Phạm vi:** 4 loại tấn công – quét cổng (T1046), dò mật khẩu SSH (T1110), tấn công ứng dụng web (T1190), từ chối dịch vụ (T1498/T1499); 19 kỹ thuật ATT&CK liên quan; lab VirtualBox host-only. Agent chỉ đề xuất, không tự động ngăn chặn lưu lượng.

## 4. Phương pháp nghiên cứu

Nghiên cứu tài liệu về IDS/IPS, ATT&CK và AI agent; thực nghiệm có kiểm soát trong lab, mỗi đợt tấn công đều được ghi giờ, lệnh và địa chỉ IP để làm đáp án; phát triển lặp theo tuần với quy ước dữ liệu chung và review mã nguồn qua pull request; đánh giá định lượng bằng cùng bộ sự cố, cùng đáp án và cùng chỉ số cho mọi cấu hình.

## 5. Bố cục báo cáo

Ngoài phần mở đầu và kết luận, báo cáo gồm 3 chương:

- **Chương 1 – Cơ sở lý thuyết:** giới thiệu đề tài; IDS/IPS và Suricata; khung MITRE ATT&CK; mô hình ngôn ngữ lớn và kiến trúc AI agent; công cụ và công nghệ sử dụng.
- **Chương 2 – Phân tích và thiết kế hệ thống:** yêu cầu hệ thống, kiến trúc tổng thể, thiết kế module tiền xử lý và gom sự cố, thiết kế AI agent và công cụ tra cứu, thiết kế cơ sở dữ liệu.
- **Chương 3 – Xây dựng và thực nghiệm:** dựng lab và kịch bản tấn công, cài đặt pipeline, cài đặt agent, xây dựng dashboard, đánh giá 3 cấu hình và thảo luận kết quả.
