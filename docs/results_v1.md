# Kết quả đánh giá v1 – 3 cấu hình trên dữ liệu lab

**Thiết lập**
- 30 sự cố lab (`data/sample/incidents_lab.json`), đáp án đã ghép của TV1 (`data/sample/matched_lab.json`, sau commit 8eaf101: SYN flood là T1499.001, sự cố 7 và 18 có đáp án).
- Chỉ Suricata: `app/baseline_suricata.py`, suy loại tấn công từ từ khóa trong tên luật.
- Agent: kết quả Lần 4 của TV2 trên Cloudflare Workers AI (`@cf/openai/gpt-oss-20b`), hai cấu hình cùng nhà cung cấp, `temperature = 0`, mỗi cấu hình chạy một lần.
- Cảnh báo giả tính giống `agent/score_lab.py`: sự cố benign (đáp án benign hoặc không khớp đợt nào trong `attack_log.md`) bị gán là tấn công; sự cố lỗi cũng tính là cảnh báo giả. Chỉ Suricata báo cho mọi sự cố nên 17/17 sự cố benign đều là cảnh báo giả. Mức giảm = (Suricata − agent) / Suricata.
- Lệnh tạo lại file này:

```
python app/baseline_suricata.py data/sample/incidents_lab.json -o data/results/baseline.json
python app/evaluate.py --labels data/sample/matched_lab.json --alert-all "Chỉ Suricata" ^
    --run "Chỉ Suricata=data/results/baseline.json" ^
    --run "Agent không tra cứu=data/results/cf_lab_nolookup.json" ^
    --run "Agent có tra cứu=data/results/cf_lab_lookup.json" --out docs/results_v1.md
```

## Nhận xét

1. **Agent giảm mạnh cảnh báo giả.** Trên 17 sự cố benign, agent có tra cứu chỉ báo nhầm 2 (sự cố 16, 17, đều là cảnh báo `SURICATA HTTP ...`), giảm 88% so với chỉ Suricata; không tra cứu báo nhầm 3, giảm 82%. Phần lớn sự cố nhiễu (ICMP, cảnh báo giao thức `SURICATA ...`) được agent gán đúng là benign.
2. **Agent phân loại đúng hơn rõ rệt, nhất là brute force SSH.** Đúng loại tấn công tăng từ 8/14 (chỉ Suricata) lên 11/14 và 12/14. Quy tắc từ khóa chỉ bắt được 1/5 đợt brute force: phần lớn cảnh báo trong các đợt Hydra là `ET SCAN Potential SSH Scan`, nên bỏ phiếu theo từ khóa nghiêng về quét cổng; cả hai cấu hình agent đều đúng 5/5.
3. **Tra cứu ATT&CK loại bỏ mã bịa, đổi lại chậm hơn một chút.** Không tra cứu, LLM đưa ra 3 mã ngoài danh sách của đề tài (T1055, T1071.001 cho tấn công web; T1499 thay vì T1499.001) và đúng mã 9/13; có tra cứu đúng 11/13, không mã nào ngoài danh sách. Thời gian trung bình tăng từ 1,6 lên 2,1 giây mỗi sự cố.

**Hạn chế cần ghi trong báo cáo:** chỉ 14 sự cố có đáp án, trong đó 1 sự cố benign, nên tỷ lệ phần trăm dao động mạnh. Sự cố 7 (Nmap dò OS, chỉ sinh cảnh báo `SURICATA ...`) sai ở cả 3 cấu hình; sự cố 29 (SQLi time-based) có cùng cảnh báo với sự cố benign 15 nên không cấu hình nào đúng được cả hai. Prompt được chỉnh trên chính dữ liệu này, chưa có bộ kiểm thử riêng.

## Bảng kết quả (sinh tự động bởi `app/evaluate.py`)

Chạy lúc 2026-12-23 12:04. Đáp án: `data/sample/matched_lab.json`.

- Chỉ Suricata: `data/results/baseline.json`
- Agent không tra cứu: `data/results/cf_lab_nolookup.json`
- Agent có tra cứu: `data/results/cf_lab_lookup.json`

Số sự cố có đáp án: **14** (ssh_bruteforce: 5, port_scan: 3, web_attack: 3, dos: 2, benign: 1); **16** sự cố không khớp đợt nào trong attack_log (chỉ dùng cho chỉ số cảnh báo giả)

| Chỉ số | Chỉ Suricata | Agent không tra cứu | Agent có tra cứu |
|---|---|---|---|
| Đúng loại tấn công | 8/14 (57%) | 11/14 (79%) | 12/14 (86%) |
| Macro-F1 loại tấn công | 0.62 | 0.69 | 0.82 |
| Đúng mã ATT&CK (kỹ thuật gốc) | 7/13 (54%) | 9/13 (69%) | 11/13 (85%) |
| Sự cố bình thường được loại đúng | 1/1 (100%) | 0/1 (0%) | 1/1 (100%) |
| Cảnh báo giả / sự cố benign | 17/17 (100%) | 3/17 (18%) | 2/17 (12%) |
| Mức giảm cảnh báo giả so với Chỉ Suricata | 0% | 82% | 88% |
| Tấn công bị bỏ sót (→ benign) | 2 | 1 | 2 |
| Mã ATT&CK ngoài danh sách kỹ thuật của dự án | 0 | 3 | 0 |
| Sự cố lỗi / không có kết quả | 0 | 1 | 0 |
| Thời gian TB / sự cố | 0 ms | 1575 ms | 2053 ms |

**Độ phủ (recall) theo loại tấn công**

| Loại (số sự cố) | Chỉ Suricata | Agent không tra cứu | Agent có tra cứu |
|---|---|---|---|
| port_scan (3) | 2/3 (67%) | 2/3 (67%) | 2/3 (67%) |
| ssh_bruteforce (5) | 1/5 (20%) | 5/5 (100%) | 5/5 (100%) |
| web_attack (3) | 2/3 (67%) | 2/3 (67%) | 2/3 (67%) |
| dos (2) | 2/2 (100%) | 2/2 (100%) | 2/2 (100%) |
| benign (1) | 1/1 (100%) | 0/1 (0%) | 1/1 (100%) |

**Chi tiết từng sự cố**

| Sự cố | Đáp án | Chỉ Suricata | Agent không tra cứu | Agent có tra cứu |
|---|---|---|---|---|
| 7 | port_scan · T1046 | ✗ benign · - ✗ | ✗ benign · - ✗ | ✗ benign · - ✗ |
| 9 | port_scan · T1046 | ✓ port_scan · T1046 ✓ | ✓ port_scan · T1046 ✓ | ✓ port_scan · T1046 ✓ |
| 15 | benign · - | ✓ benign · - | ✗ web_attack · T1071.001 | ✓ benign · - |
| 18 | ssh_bruteforce · T1110 | ✗ port_scan · T1046 ✗ | ✓ ssh_bruteforce · T1110.001 ✓ | ✓ ssh_bruteforce · T1110.001 ✓ |
| 19 | ssh_bruteforce · T1110 | ✗ port_scan · T1046 ✗ | ✓ ssh_bruteforce · T1110.001 ✓ | ✓ ssh_bruteforce · T1110.001 ✓ |
| 20 | dos · T1499.001 | ✓ dos · T1499.001 ✓ | ✓ dos · T1499 ✓ | ✓ dos · T1499.001 ✓ |
| 22 | web_attack · T1190 | ✓ web_attack · T1190 ✓ | ✓ web_attack · T1055 ✗ | ✓ web_attack · T1190 ✓ |
| 24 | port_scan · T1046 | ✓ port_scan · T1046 ✓ | ✓ port_scan · T1046 ✓ | ✓ port_scan · T1046 ✓ |
| 25 | ssh_bruteforce · T1110 | ✗ port_scan · T1046 ✗ | ✓ ssh_bruteforce · T1110.001 ✓ | ✓ ssh_bruteforce · T1110.001 ✓ |
| 26 | ssh_bruteforce · T1110 | ✗ port_scan · T1046 ✗ | ✓ ssh_bruteforce · T1110.001 ✓ | ✓ ssh_bruteforce · T1110.001 ✓ |
| 27 | ssh_bruteforce · T1110 | ✓ ssh_bruteforce · T1110 ✓ | ✓ ssh_bruteforce · T1110.001 ✓ | ✓ ssh_bruteforce · T1110.001 ✓ |
| 28 | dos · T1499.001 | ✓ dos · T1499.001 ✓ | ✓ dos · T1499 ✓ | ✓ dos · T1499.001 ✓ |
| 29 | web_attack · T1190 | ✗ benign · - ✗ | ✓ web_attack · T1071.001 ✗ | ✗ benign · - ✗ |
| 30 | web_attack · T1190 | ✓ web_attack · T1190 ✓ | ✗ - · - ✗ | ✓ web_attack · T1190 ✓ |
