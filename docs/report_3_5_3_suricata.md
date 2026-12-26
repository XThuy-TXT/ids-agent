# 3.5.3. Phân tích và thảo luận — phần Suricata (TV1)

*Ghi chú: đây là phần đóng góp của TV1 cho mục 3.5.3, tập trung vào nguyên nhân bắt nguồn từ Suricata/tầng log. TV2/TV3 bổ sung thêm phần phân tích về prompt/model và dữ liệu khi ghép bản cuối.*

Dựa trên kết quả đánh giá chính thức của agent (Lần 4, chấm lại 21/12/2026, nhà cung cấp Cloudflare Workers AI, 14/30 sự cố có đáp án đối chiếu, 17/30 sự cố benign dùng để đo cảnh báo giả — nguồn: `docs/notes_llm.md`):

| Chỉ số | Agent không tra cứu | Agent có tra cứu |
|---|---|---|
| Loại tấn công đúng | 11/14 | 12/14 |
| Mã ATT&CK đúng (kỹ thuật gốc) | 9/13 | 11/13 |
| Cảnh báo giả / 17 sự cố benign (so với chỉ Suricata: 17/17) | 3 (giảm 82%) | 2 (giảm 88%) |

So với việc chỉ dùng Suricata — nơi mọi sự cố benign đều sinh ít nhất một cảnh báo, tương đương 17/17 trường hợp cần người vận hành xem lại — agent giảm được 82–88% số sự cố benign bị báo động nhầm, nhờ phân biệt được cảnh báo nhiễu giao thức (`SURICATA STREAM...`, `ICMPv4 unknown code`...) với cảnh báo tấn công thực sự.

Tuy nhiên 2 trường hợp agent phân tích sai bắt nguồn trực tiếp từ hạn chế của Suricata, không phải lỗi thiết kế agent:

- **Sự cố 7 (Nmap dò OS sơ bộ, Tuần 1)**: Suricata chỉ ghi 2 cảnh báo bất thường giao thức chung chung, không kích hoạt bất kỳ luật ET SCAN chuyên biệt nào (khác hẳn lượt quét chính thức cùng ngày, kích hoạt 8 loại luật ET SCAN — mục 3.1). Vì sự cố chỉ gồm cảnh báo dạng "SURICATA ..." — đúng đặc điểm agent được dạy coi là nhiễu — agent có tra cứu xếp nhầm thành `benign` thay vì `port_scan`. Gốc rễ là Suricata không sinh đủ tín hiệu đặc trưng, không phải lỗi suy luận của agent.
- **Sự cố 15 và 29 (benign và SQL Injection time-based blind)**: cả hai chỉ sinh cùng một tên cảnh báo ("ET HUNTING curl User-Agent to Dotted Quad"), không liên quan gì tới nội dung SQLi (đúng như phát hiện ở Kiểm thử 11, mục 3.1 — SQLi time-based né được toàn bộ luật). Hai sự cố chỉ khác nhau ở số lượng cảnh báo (1 so với 5) và cổng đích (8080 so với 80) — tín hiệu quá nghèo để phân loại chắc chắn, nên agent phân loại không ổn định giữa các lần chạy: lần 1 chỉ đúng một trong hai (gán sự cố 29 là benign), lần 2 và 3 đúng cả hai. Đây là ca sát ranh giới, kết quả dao động theo từng lần gọi mô hình chứ không phải phân biệt được một cách tin cậy.

**Kết luận**: phần lớn cải thiện của agent so với Suricata thuần đến từ khả năng đọc hiểu ngữ cảnh nhiều cảnh báo trong một sự cố. Nhưng hiệu quả này bị giới hạn bởi chính chất lượng tín hiệu Suricata cung cấp — khi Suricata chỉ sinh nhiễu chung chung, hoặc hai loại sự cố để lại dấu vết log gần như giống nhau (chỉ khác số lượng và cổng), agent không có đủ thông tin để phân loại ổn định. Đây là hạn chế cố hữu của việc chỉ dựa vào log IDS dạng signature-based, cần đưa vào mục hạn chế (Chương 5).