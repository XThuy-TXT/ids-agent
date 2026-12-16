# Ghi chép thử nghiệm LLM (TV2)

Ghi lại mỗi lần chạy agent: cấu hình, kết quả, nhận xét. Dùng cho báo cáo mục 3.3 và 3.5.

## Lần 1 – 15/12/2026: so sánh 2 cấu hình agent trên 9 sự cố giả

**Thiết lập**
- Dữ liệu: `data/sample/incidents_fake.json` (9 sự cố giả), đáp án `data/sample/answers.json`.
- Model: `openai/gpt-oss-20b` qua Groq (gói miễn phí), `temperature=0`, `reasoning_effort="low"`.
- Cấu hình "không tra cứu": `analyze_one.py`, LLM tự đoán loại và mã ATT&CK theo trí nhớ, 1 lần gọi.
- Cấu hình "có tra cứu": `analyze_tool.py`, LLM chọn mã trong 18 kỹ thuật, gọi công cụ `lookup_attack`
  (dữ liệu ATT&CK STIX 20.1) rồi chọn biện pháp từ kết quả tra.
- Lệnh: `python agent/analyze_batch.py data/sample/incidents_fake.json --lookup off|on -o data/results/...`
- Mã ATT&CK chấm theo kỹ thuật gốc (T1110.001 khớp T1110). Sự cố 6 không có mã đáp án nên không chấm mã.

**Kết quả tổng**

| Chỉ số | Không tra cứu | Có tra cứu |
|---|---|---|
| Loại tấn công đúng | 9/9 | 9/9 |
| Mã ATT&CK đúng | 5/8 | 5/8 |
| Sự cố lỗi | 0 | 0 |
| Biện pháp có mã M10xx từ ATT&CK | 0/9 | 9/9 |
| Thời gian TB / sự cố | 0,9 giây | 13,4 giây |

**Chi tiết mã ATT&CK**

| Sự cố | Dấu hiệu | Đáp án | Không tra cứu | Có tra cứu |
|---|---|---|---|---|
| 1 | ET SCAN Nmap, cổng 22/80/443 | T1046 | T1046 ✓ | T1595.001 ✗ |
| 2 | ET SCAN Potential SSH Scan | T1046 | T1046 ✓ | T1595.002 ✗ |
| 3 | ET DOS NTP DDoS | T1498 | T1496 ✗ | T1498.001 ✓ |
| 4 | ET WEB_SERVER SQL Injection | T1190 | T1059.001 ✗ | T1190 ✓ |
| 5 | ET BRUTE_FORCE SSH | T1110 | T1110.001 ✓ | T1110.001 ✓ |
| 6 | ET POLICY Suspicious User-Agent | – | T1071.001 | T1190 |
| 7 | ET SCAN MSSQL 1433 | T1046 | T1046 ✓ | T1595.002 ✗ |
| 8 | ET BRUTE_FORCE SSH | T1110 | T1110.001 ✓ | T1110.001 ✓ |
| 9 | ET WEB_SERVER SQL Injection | T1190 | T1055 ✗ | T1190 ✓ |

**Nhận xét**
1. Loại tấn công đúng 9/9 ở cả hai cấu hình vì tên luật Suricata đã chứa gần như sẵn nhãn
   (SCAN, DOS, BRUTE_FORCE, WEB_SERVER). Con số này lạc quan, cần kiểm lại trên dữ liệu lab thật,
   nơi một sự cố có nhiều luật lẫn lộn.
2. Tổng số mã đúng bằng nhau (5/8) nhưng sai ở chỗ khác nhau:
   - Không tra cứu: bịa mã không liên quan cho DoS và SQL injection (T1496, T1059.001, T1055).
   - Có tra cứu: sửa đúng hết DoS và SQL injection, nhưng cả 3 sự cố quét cổng chọn T1595
     (Active Scanning, trinh sát từ bên ngoài) thay vì T1046 (quét dịch vụ trong mạng).
     Cả hai mã đều nằm trong danh sách `port_scan`; lỗi do prompt chưa nói khi nào chọn mã nào.
3. Có tra cứu thì mọi biện pháp đều có mã M10xx lấy từ ATT&CK và kiểm tra được, đúng yêu cầu đề cương.
   Tuy nhiên sự cố 6 và 9 chép cả 8 biện pháp thay vì chọn lọc.
4. Có tra cứu chậm hơn khoảng 15 lần (13,4 so với 0,9 giây). Mỗi sự cố cần 2 lần gọi LLM và prompt dài hơn;
   nghi do chạm giới hạn token/phút của gói miễn phí nên thư viện Groq tự chờ rồi gọi lại. Cần kiểm tra thêm.

**Việc tiếp theo**
- Sửa prompt của `analyze_tool.py`: phân biệt T1046 (quét trong mạng nội bộ) và T1595 (trinh sát từ bên ngoài);
  yêu cầu chọn 2–3 biện pháp phù hợp nhất. Chạy lại chế độ có tra cứu, ghi kết quả vào "Lần 2".
- Chốt đáp án sự cố 6 (`benign` hay `web_attack`) với file `labels_fake.json` của TV3.
- Chạy cả hai chế độ trên `incidents_lab.json` khi TV1 có thêm các đợt brute force, SQLi, DoS.
