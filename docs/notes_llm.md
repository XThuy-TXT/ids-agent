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

## Lần 2 – 16/12/2026: sửa prompt của cấu hình "có tra cứu"

**Thay đổi** (chỉ sửa prompt trong `agent/analyze_tool.py`, phần kiểm tra giữ nguyên)
- Thêm câu phân biệt: T1046 là dò quét dịch vụ trong mạng nội bộ; T1595 là trinh sát từ Internet bên ngoài.
  IP nguồn là địa chỉ riêng (192.168.x.x, 10.x.x.x) thì chọn T1046.
- Bước chọn biện pháp: chỉ chọn 2–3 biện pháp phù hợp nhất, không chép hết danh sách.
- Kết quả: `data/results/agent_lookup_v2.json` (lần 1 giữ nguyên ở `agent_lookup.json` để so).

**Kết quả** (cùng 9 sự cố giả, chấm với `answers.json`)

| Chỉ số | Không tra cứu | Có tra cứu – lần 1 | Có tra cứu – lần 2 |
|---|---|---|---|
| Loại tấn công đúng | 9/9 | 9/9 | 8/9 |
| Mã ATT&CK đúng | 5/8 | 5/8 | **8/8** |
| Số biện pháp TB / sự cố (tối đa) | 0 | 3,4 (8) | 2,4 (3) |
| Thời gian TB / sự cố | 0,9 giây | 13,4 giây | 11,7 giây |

**Nhận xét**
1. Một câu phân biệt trong prompt sửa được cả 3 sự cố quét cổng (1, 2, 7) từ T1595 về T1046. Mã ATT&CK đúng 8/8.
   Lỗi ở lần 1 là do prompt thiếu hướng dẫn, không phải do công cụ tra cứu.
2. Không còn sự cố nào chép hết danh sách biện pháp: tối đa 3, các biện pháp chọn ra hợp với dấu hiệu
   (ví dụ quét cổng chọn M1030 Network Segmentation, M1031 Network Intrusion Prevention, M1042 Disable or Remove Feature).
3. "Sai" duy nhất là sự cố 6 (ET POLICY Suspicious User-Agent): agent trả `benign`, `answers.json` ghi `web_attack`,
   còn `labels_fake.json` của TV3 ghi `benign`. Đây là sự cố mơ hồ; nếu nhóm chốt `benign` thì kết quả là 9/9.
4. Thời gian dao động lớn (1,8 đến 21,9 giây): 3 sự cố đầu nhanh, các sự cố sau chậm.
   Củng cố giả thuyết chạm giới hạn token/phút của gói miễn phí Groq. Nên thử `--sleep` lớn hơn để kiểm chứng.

**Việc tiếp theo**
- Chốt đáp án sự cố 6 và dùng chung một file đáp án với TV3.
- Thử `--sleep 10` để xem thời gian xử lý có đều lại không.
- Chạy trên `incidents_lab.json` khi TV1 có thêm dữ liệu.

## Quyết định – 17/12/2026: đáp án sự cố 6

- Sự cố 6 (ET POLICY Suspicious User-Agent, cổng 443, 45 cảnh báo) chốt là `web_attack`, mức `low`.
- Quy tắc (ghi trong `docs/schema.md`): luật POLICY nhắm vào cổng web (80, 443) là `web_attack` mức `low`;
  POLICY ở cổng khác là `benign`.
- Lý do: sự cố mang tính "đáng ngờ nhưng chưa rõ"; với công cụ hỗ trợ người vận hành có nút bác bỏ,
  báo nhẹ để người kiểm tra tốt hơn bỏ qua. Chỉ số cảnh báo giả sẽ đo trên lưu lượng bình thường thật của lab.
- Hệ quả: lần 2 agent trả `benign` cho sự cố 6 nên loại tấn công là 8/9 (mã ATT&CK vẫn 8/8).
  Nhận xét cho báo cáo: agent đánh giá sự cố mơ hồ nhẹ tay hơn nhóm, người vận hành vẫn cần xem lại.
- Cần TV3 sửa sự cố 6 trong `data/sample/labels_fake.json` thành `web_attack` cho khớp.

## Quyết định – 19/12/2026: mức độ (severity) suy ra từ loại tấn công

- LLM không chọn `severity` nữa. Sau khi kết quả qua `validate`, hàm `add_severity` trong `agent/analyze_one.py`
  điền mức độ theo bảng cố định; áp dụng cho cả hai cấu hình (không tra cứu / có tra cứu) và `run_all.py`.

| attack_type | Giai đoạn tấn công (tactic ATT&CK) | severity |
|---|---|---|
| port_scan | Trinh sát (Reconnaissance, Discovery) | low |
| ssh_bruteforce | Cố xâm nhập (Credential Access) | medium |
| web_attack | Cố xâm nhập (Initial Access) | medium |
| dos | Gây gián đoạn dịch vụ (Impact) | high |
| benign | Không phải tấn công | low |

- Căn cứ: Nhóm suy ra mức độ theo giai đoạn tấn công trong ATT&CK: trinh sát thấp, cố xâm nhập trung bình,
  gây gián đoạn cao. Đây là quy ước đơn giản hóa; thực tế còn phải xét mức thành công và giá trị tài sản theo
  NIST SP 800-61, nhóm ghi điều này ở phần hạn chế và hướng phát triển.
- Lý do không để LLM chọn: prompt cũ không có tiêu chí nên LLM chọn theo cảm tính (sự cố 1, quét cổng nội bộ,
  bị gán `high`); tính bằng code thì kết quả ổn định giữa các lần chạy và luôn khớp bảng.
- Hệ quả: severity đúng khi và chỉ khi attack_type đúng, nên không đo độ chính xác severity riêng
  (đề cương cũng không có chỉ số này).
- Đã cân nhắc: lấy theo `alert.severity` của Suricata (1–3). Gác lại vì cần TV1 thêm trường vào định dạng sự cố.

## Quyết định – 20/12/2026: thêm T1499.001 vào danh sách mã (18 → 19)

- SYN flood (kiểu DoS duy nhất trong lab, hping3) khớp nhất với T1499.001 OS Exhaustion Flood: trang ATT&CK
  của mã này nêu rõ SYN flood và ACK flood. Danh sách 18 mã cũ không có mã này nên agent chỉ chọn được mã cha.
- Đã thêm vào nhóm `dos` trong `agent/build_techniques.py`, chạy lại ra `techniques.json` 19 kỹ thuật
  (ATT&CK 20.1). 18 mã cũ không đổi; T1499.001 có 1 biện pháp (M1037 Filter Network Traffic), đã có sẵn
  trong bộ, nên tổng số biện pháp vẫn là 25. Vẫn trong khoảng 15–20 kỹ thuật của đề cương.
- Prompt `analyze_tool.py` thêm câu phân biệt mã dos: SYN/ACK flood → T1499.001; ngập băng thông → T1498.001;
  cạn tài nguyên dịch vụ web (HTTP flood) → T1499.002.
- Cần TV1 sửa đáp án SYN flood trong `lab/make_labels.py` / `data/labels_lab.json` từ T1498 thành T1499.001,
  nếu không cách chấm theo kỹ thuật gốc sẽ tính T1499.001 là sai (T1499 ≠ T1498).
