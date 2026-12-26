# LỜI NÓI ĐẦU

Suricata có thể tạo nhiều cảnh báo cho cùng một sự cố. Nhóm xây dựng AI agent để tổng hợp bằng chứng, nhận diện hành vi và đề xuất biện pháp theo MITRE ATT&CK. Người vận hành kiểm tra và quyết định có chấp nhận kết luận hay không.

Nhóm xin chân thành cảm ơn TS. Lê Anh Tiến, Khoa Công nghệ thông tin, Học viện Kỹ thuật Mật mã, đã tận tình hướng dẫn và góp ý định hướng cho đề tài, trong đó có góp ý thay kỹ thuật RAG bằng tra cứu tri thức có cấu trúc. Do thời gian và kinh nghiệm còn hạn chế, báo cáo khó tránh khỏi thiếu sót; nhóm rất mong nhận được ý kiến đóng góp của thầy cô và các bạn.

Hà Nội, tháng 12 năm 2026

Nhóm sinh viên thực hiện: Trịnh Trung Kiên, Đỗ Anh Tú, Trần Xuân Thủy

# TÓM TẮT

Hệ thống gom cảnh báo Suricata theo cặp IP và khoảng nghỉ 5 phút. Agent dùng `gpt-oss-20b` trên Cloudflare Workers AI và công cụ tra cứu 19 kỹ thuật ATT&CK. Kết quả được lưu trong SQLite để người vận hành duyệt trên Streamlit.

Trong 30 sự cố lab, 14 sự cố có nhãn phân loại và 13 có mã kỹ thuật. So với luật từ khóa, agent có tra cứu nâng tỷ lệ đúng loại từ 57% lên 86% và đúng mã từ 54% lên 85%. Theo quy ước chuyển mọi cảnh báo Suricata cho người trực, số báo nhầm giảm từ 17 xuống 2 (88%). Agent xử lý trung bình 2,1 giây mỗi sự cố.

Trên bộ kiểm thử giữ lại gồm 24 sự cố mà prompt chưa từng được chỉnh theo, agent có tra cứu gán đúng 87% mã ATT&CK và phân loại đúng trung bình 86%, so với 60% và 75% của luật từ khóa.

**Từ khóa:** IDS/IPS, Suricata, MITRE ATT&CK, mô hình ngôn ngữ lớn, AI agent, tool calling.

# MỞ ĐẦU

## 1. Tính cấp thiết của đề tài

Trong lab, một đợt SYN flood tạo khoảng 170.000 cảnh báo chỉ trong vài chục giây. Ngược lại, một số đợt tấn công không sinh cảnh báo. Nhóm dùng LLM để phân tích các dấu hiệu thu được và đối chiếu mã kỹ thuật với ATT&CK. Người vận hành kiểm tra bằng chứng trước khi quyết định.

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

Nhóm ghi thời gian, lệnh và địa chỉ IP của từng đợt thử để lập nhãn đối chiếu. Ba cấu hình được chấm trên cùng tập sự cố, cùng nhãn và cùng chỉ số.

## 5. Bố cục báo cáo

Ngoài phần mở đầu và kết luận, báo cáo gồm 3 chương:

- **Chương 1 – Cơ sở lý thuyết:** giới thiệu đề tài; IDS/IPS và Suricata; khung MITRE ATT&CK; mô hình ngôn ngữ lớn và kiến trúc AI agent; công cụ và công nghệ sử dụng.
- **Chương 2 – Phân tích và thiết kế hệ thống:** yêu cầu hệ thống, kiến trúc tổng thể, thiết kế module tiền xử lý và gom sự cố, thiết kế AI agent và công cụ tra cứu, thiết kế cơ sở dữ liệu.
- **Chương 3 – Xây dựng và thực nghiệm:** dựng lab và kịch bản tấn công, cài đặt pipeline, cài đặt agent, xây dựng dashboard, đánh giá 3 cấu hình và thảo luận kết quả.
