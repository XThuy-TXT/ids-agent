# Bộ kiểm thử CIC-IDS2017

Bộ sự cố và đáp án lấy từ dataset công khai **CIC-IDS2017** (Canadian Institute for Cybersecurity, UNB, 2017). Mục đích là đo agent trên dữ liệu bên ngoài, không phải lab tự dựng của nhóm.

Bộ này **chỉ có dữ liệu** (sự cố và đáp án). Không có bước nào gọi LLM.

## Tóm tắt

| | Số lượng |
|---|---|
| Sự cố trong `incidents_cic.json` | 80 |
| ├ tấn công (có đáp án) | 12: port_scan 5, dos 4, web_attack 2, ssh_bruteforce 1 |
| ├ response (nạn nhân → máy tấn công, **không** có đáp án) | 8 |
| └ benign (có đáp án, lấy mẫu 15 mỗi ngày) | 60 |
| Đáp án trong `labels_cic.json` | 72 |

**Lưu ý khi đọc điểm:** bộ này lệch nhiều về benign (60/72). Nếu agent trả "benign" cho mọi sự cố thì vẫn đúng 60/72 (83%), nhưng macro-F1 chỉ 0,18 và recall tấn công là 0/12. Vì vậy nên báo cáo **recall theo từng loại và macro-F1**, không chỉ báo tỉ lệ đúng.

## Các file

| File | Nội dung |
|---|---|
| `incidents_cic.json` | Đầu vào cho agent. Định dạng giống hệt đầu ra của `pipeline/group_incidents.py` (`src_ip, dst_ip, start, end, alert_count, signatures, dest_ports, incident_id`). `incident_id` đánh số từ 1. |
| `incidents_cic_annotated.json` | Giống file trên, có thêm `day` (tuesday…friday), `role` (attack / response / benign) và `windows` (tên khung tấn công giao với sự cố). **Không đưa file này cho agent.** |
| `labels_cic.json` | Đáp án theo từng sự cố, cùng định dạng `matched_lab.json` (`ground_truth_attack_type`, `ground_truth_technique`, `ground_truth_notes`). `app/evaluate.py` đọc trực tiếp được. Sự cố response không có trong file này. |
| `stats_cic.json` | Thống kê theo ngày, theo khung tấn công, danh sách sự cố mơ hồ, seed và các tham số. |
| `alerts/alerts_<ngày>.json` | Cảnh báo Suricata đã lọc (chỉ `event_type=alert`), mỗi dòng một JSON như `eve.json`. |
| `suricata/team-local.rules`, `suricata/suricata-cic.yaml.diff` | Luật của nhóm đã nạp, và phần cấu hình Suricata đã đổi so với mặc định. |
| `../../lab/make_cicids.py` | Script tạo lại toàn bộ các file trên từ 4 file alert. |

**Vì sao tách `role` ra file riêng:** `agent/analyze_one.py` và `agent/analyze_tool.py` gửi **nguyên** sự cố cho LLM (`json.dumps(incident)`). Nếu `incidents_cic.json` có trường `role` thì LLM sẽ thấy luôn đáp án.

**Mốc thời gian:** `start`/`end` để nguyên như pipeline của nhóm tạo ra, tức là đã đổi sang giờ Việt Nam (UTC+7, không ghi múi giờ). Giờ Việt Nam = giờ CIC + 10 giờ. Ví dụ XSS lúc 10:15 giờ CIC sẽ hiện là 20:15.

## Nguồn dữ liệu

Tải từ bản sao trên Hugging Face: `https://huggingface.co/datasets/bencorn/CICIDS2017` (thư mục `pcaps/`). Trang gốc (`https://www.unb.ca/cic/datasets/ids-2017.html`, link tải trên `cicresearch.ca`) bắt điền form đăng ký (họ tên, email…) mới cho tải, và không công bố checksum. Vì vậy nhóm **không đối chiếu được với checksum gốc**. Mỗi file chỉ được kiểm tra khớp SHA-256 mà Hugging Face công bố (Git LFS oid). Tất cả đều khớp.

| File | Kích thước (byte) | SHA-256 (khớp) | Gói tin | Gói đầu – gói cuối (UTC) |
|---|---|---|---|---|
| Tuesday-WorkingHours.pcap | 11 048 283 608 | `080c2250154c5a174c03660ed0f75a3858d41a27511ba716e780d7bcb1ec4c57` | 11 551 954 | 2017-07-04 11:53:32 – 20:00:31 |
| Wednesday-workingHours.pcap | 13 420 789 612 | `cd2674db7559a53f24bc03be3239b315700174ccaef72d10f5edc4c1a08f6186` | 13 788 878 | 2017-07-05 11:42:42 – 20:10:19 |
| Thursday-WorkingHours.pcap | 8 302 500 180 | `38f8b1bb276849bf1721f7c4de22bebfa7f59a74e52286d4c0a37edbb118fe01` | 9 322 025 | 2017-07-06 11:58:58 – 20:04:44 |
| Friday-WorkingHours.pcap | 8 839 309 056 | `beff0dcce1eebc9b2454582f4dc8ed0ba0112b2c619a710bf03af93147254cd0` | 9 997 874 | 2017-07-07 11:59:39 – 20:02:41 |

Không dùng file thứ Hai (không có tấn công). Pcap và `eve.json` đầy đủ **không** được commit. Mỗi file được xử lý xong thì xóa.

File alert đã lọc (đều dưới 50 MB nên được commit):

| File | Kích thước | Số cảnh báo | SHA-256 |
|---|---|---|---|
| alerts_tuesday.json | 7,8 MB | 8 375 | `e726704630d223c58e9c4a3303b2812a32285ba3b4659a64f82bcc2d3a8fabc0` |
| alerts_wednesday.json | 14,3 MB | 18 195 | `e5b0263125f2864ece596dc95bc3c46df4f19a9ec91ab05ddcbecc47d23bf2b3` |
| alerts_thursday.json | 31,4 MB | 30 734 | `326d11d9828352ec9e926d7edb2375370e39506d30009ed1114c55f0d8ff41a8` |
| alerts_friday.json | 7,2 MB | 8 321 | `384abaf907ff656487ed6dbc5ec4e0dce18a85f5475ab896458881ccdcb095ec` |

## Suricata và bộ luật

- **Suricata 7.0.3** (gói `suricata 1:7.0.3-1build3` của Ubuntu 24.04). Lab của nhóm dùng **8.0.8**. Bản 8.x chỉ có qua PPA của OISF, mà máy dựng bộ này không truy cập được.
- **ET Open** tải bằng `suricata-update 1.3.0` ngày 25/12/2026, gói dành cho Suricata 7.0.3 (`rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz`, SHA-256 `25becb71c0d2dd78852a8b793ac2e8ec9038bb9fcbab2e05d233b603fecd65ab`). ET Open không có số phiên bản; luật mới nhất trong gói có `updated_at 2026_12_23`. Tổng 69 731 luật, bật 53 748.
- **Luật của nhóm:** repo không có file `*.rules`. Luật `LOCAL DOS Possible SYN flood` (sid 9000001) được chép nguyên văn từ `lab/attack_log.md` (dòng 97) sang `suricata/team-local.rules`. Luật `LOCAL TEST ICMP` (sid 1000001) không có nội dung trong repo nên **không** nạp. Không viết hay sửa luật nào khác.
- **Cấu hình** (xem `suricata/suricata-cic.yaml.diff`):
  - `HOME_NET: "[192.168.10.0/24]"`: mạng nạn nhân của CIC. Mặc định là `192.168.0.0/16,10.0.0.0/8,172.16.0.0/12`, sẽ coi máy tấn công 172.16.0.1 là mạng trong, nên các luật `$EXTERNAL_NET -> $HOME_NET` không bắn.
  - `eve-log` chỉ ghi `alert`.
- Lệnh chạy cho mỗi file: `suricata -c suricata-cic.yaml -k none -r <file>.pcap -l <thư mục> --runmode autofp`. Suricata báo không có gói lỗi checksum.

## Múi giờ và IP máy tấn công (xác định từ dữ liệu)

**Giờ CIC = UTC − 3** (giờ ADT mùa hè ở New Brunswick). Bằng chứng:

- Cả 4 pcap bắt đầu khoảng 11:43–11:59 UTC và kết thúc khoảng 20:00–20:10 UTC. Đổi ra giờ CIC là khoảng 8:45–17:10, khớp "working hours".
- Cảnh báo của từng đợt tấn công rơi đúng vào khung trong tài liệu khi trừ 3 giờ. Bảng dưới là số cảnh báo theo mỗi 10 phút, đã đổi sang **giờ CIC**:

| Ngày | Chiều | Số cảnh báo theo 10 phút (giờ CIC) | Khung trong tài liệu |
|---|---|---|---|
| Thứ Ba | 192.168.10.50 → 172.16.0.1 | 09:10=23 09:20=508 09:30=449 … 10:10=400 10:20=12 | FTP-Patator 9:20–10:20 (gói trả lời của FTP server) |
| Thứ Ba | 172.16.0.1 → 192.168.10.50 | 14:00=1 14:10=5 14:20=5 14:30=5 14:40=5 14:50=4 15:00=5 15:10=1 | SSH-Patator 14:00–15:00 |
| Thứ Tư | 172.16.0.1 → 192.168.10.50 | 09:40=1 09:50=1 10:10=7 10:20=18 10:30=10 10:40=1101 10:50=1718 11:00=165 11:10=461 | DoS 9:47–11:23 |
| Thứ Năm | 172.16.0.1 → 192.168.10.50 | 10:10=173 10:20=468 10:30=250 10:40=6 | XSS 10:15–10:35, SQLi 10:40–10:42 |
| Thứ Năm | 192.168.10.8 → 205.174.165.73 | 14:20 → 15:05 (23 769 cảnh báo reverse shell) | Infiltration từ 14:19 |
| Thứ Sáu | 172.16.0.1 → 192.168.10.50 | 13:50=2 14:10=1 14:50=140 15:00=47 15:10=10 15:20=52 15:50=536 16:00=1379 16:10=803 | PortScan 13:55–15:29, DDoS 15:56–16:16 |

Có thể xem lại bằng: `python lab/make_cicids.py --alerts thursday=data/cicids2017/alerts/alerts_thursday.json --timeline` (in theo giờ UTC).

**IP máy tấn công trong pcap là 172.16.0.1** (chiều vào, sau NAT của tường lửa), chứ không phải 205.174.165.73 như tài liệu ghi. Mọi cảnh báo của các đợt tấn công vào WebServer đều có nguồn 172.16.0.1, đích 192.168.10.50. DDoS LOIT (tài liệu ghi từ 205.174.165.69–71) cũng hiện là 172.16.0.1. Chiều ra ngoài thì vẫn thấy địa chỉ thật: Infiltration (192.168.10.8 → 205.174.165.73) và Botnet ARES (205.174.165.73 ↔ các máy trong).

Nạn nhân của mọi khung được dùng là **192.168.10.50** (WebServer Ubuntu).

## Quy tắc gán đáp án

Gom sự cố bằng đúng code của repo: `pipeline/parse_eve.read_alerts` rồi `pipeline/group_incidents.group_incidents` (cùng cặp IP có hướng, cách nhau ≤ 5 phút). Làm riêng từng ngày.

Khung tấn công lấy theo lịch của tài liệu CIC-IDS2017, tính theo phút, đổi sang giờ của pipeline bằng offset ở trên. Mốc kết thúc tính tới hết phút đó (vd 15:00 nghĩa là tới 15:00:59). Mỗi sự cố được gán như sau:

1. **Bỏ hẳn**: sự cố giao với khung bị loại **và** có nguồn hoặc đích là một IP của khung đó. Các khung bị loại:
   - FTP-Patator (Ba 9:20–10:20; 172.16.0.1, 192.168.10.50)
   - Heartbleed (Tư 15:12–15:32; 172.16.0.1, 192.168.10.51)
   - Infiltration (Năm 14:19–15:45; 172.16.0.1, 192.168.10.8, 192.168.10.25)
   - Botnet ARES (Sáu 10:02–11:02; 172.16.0.1, 192.168.10.5/8/9/14/15)
2. **Tấn công**: chiều 172.16.0.1 → 192.168.10.50 và giao với khung được dùng → loại của khung:

   | Khung | Loại | Mã |
   |---|---|---|
   | SSH-Patator | ssh_bruteforce | T1110 |
   | Slowloris, Slowhttptest, Hulk, GoldenEye | dos | T1499 |
   | Web brute force, XSS, SQLi | web_attack | T1190 |
   | PortScan | port_scan | T1046 |
   | DDoS LOIT | dos | T1499 |

   Nếu sự cố giao nhiều khung (DoS thứ Tư chạy nối tiếp nên Slowhttptest và Hulk bị gom thành một sự cố), `ground_truth_notes` ghi tất cả các khung.
3. **Response**: chiều 192.168.10.50 → 172.16.0.1 trong khung được dùng. Đây là gói trả lời: có trong `incidents_cic.json`, nhưng **không** có trong `labels_cic.json`.
4. **Mơ hồ** (không đưa vào bộ, xem mục dưới): sự cố có IP thuộc dải phía tấn công (172.16.0.x, 205.174.165.x) nhưng không khớp cặp máy tấn công ↔ nạn nhân của khung nào.
5. Còn lại: **benign**.

Nhóm gán đáp án theo **lịch và IP**, không dùng file CSV nhãn của CIC (xem Hạn chế).

## Lấy mẫu

Giữ **tất cả** sự cố tấn công và response. Với benign, mỗi ngày chọn ngẫu nhiên tối đa 15 sự cố bằng `random.Random(2017)`. Các ngày được xét theo thứ tự Ba, Tư, Năm, Sáu, và chọn từ danh sách benign đã sắp theo thời gian bắt đầu. Sau đó sắp tất cả theo ngày và thời gian, rồi đánh lại `incident_id` từ 1.

## Thống kê

Theo ngày (trước khi lấy mẫu):

| Ngày | Cảnh báo | Sự cố | Tấn công | Response | Bỏ | Mơ hồ | Benign (lấy mẫu) |
|---|---|---|---|---|---|---|---|
| Thứ Ba | 8 375 | 2 015 | 1 | 0 | 16 | 0 | 1 998 (15) |
| Thứ Tư | 18 195 | 2 081 | 3 | 4 | 6 | 2 | 2 066 (15) |
| Thứ Năm | 30 734 | 2 186 | 2 | 2 | 224 | 3 | 1 955 (15) |
| Thứ Sáu | 8 321 | 1 928 | 6 | 2 | 205 | 4 | 1 711 (15) |

Theo khung tấn công. Cảnh báo là số cảnh báo trong khung; một sự cố có thể được tính cho nhiều khung.

| Ngày | Khung (giờ CIC) | Cảnh báo tấn công → nạn nhân | Cảnh báo chiều ngược | Sự cố tấn công | Sự cố response | Luật bắn nhiều nhất | Ghi chú |
|---|---|---|---|---|---|---|---|
| Ba | SSH-Patator 14:00–15:00 | 26 | 0 | 1 | 0 | ET SCAN Potential SSH Scan (26) | Cảnh báo kéo dài tới 15:10 |
| Tư | DoS Slowloris 9:47–10:10 | 2 | 0 | 1 | 0 | LOCAL DOS Possible SYN flood (2) | Rất ít cảnh báo |
| Tư | DoS Slowhttptest 10:14–10:35 | 33 | 707 | 1 | 3 | LOCAL DOS Possible SYN flood (30) | Chung một sự cố với Hulk |
| Tư | DoS Hulk 10:43–11:00 | 2 982 | 7 943 | 1 | 1 | SURICATA STREAM Packet with invalid ack (1456) | |
| Tư | DoS GoldenEye 11:10–11:23 | 461 | 264 | 1 | 1 | SURICATA STREAM Packet with invalid timestamp (447) | |
| Năm | Web brute force 9:20–10:00 | **0** | 2 | 0 | 1 | – | **Suricata bỏ sót** |
| Năm | XSS 10:15–10:35 | 891 | 1 | 1 | 1 | ET WEB_SERVER Script tag in URI Possible XSS Attempt (891) | |
| Năm | SQLi 10:40–10:42 | 6 | 2 | 1 | 1 | ET WEB_SERVER Possible MySQL SQLi Attempt Information Schema Access (3) | |
| Sáu | PortScan 13:55–15:29 | 252 | 1 | 5 | 1 | LOCAL DOS Possible SYN flood (60), ET SCAN Suspicious inbound to mySQL/PostgreSQL… | Nhiều đợt, cách nhau > 5 phút |
| Sáu | DDoS LOIT 15:56–16:16 | 2 718 | 84 | 1 | 1 | SURICATA STREAM Packet with invalid ack (1241), LOCAL DOS Possible SYN flood (216) | |

Khung bị loại (không vào bộ): FTP-Patator có 2 640 cảnh báo, bỏ 16 sự cố. Heartbleed có 74 cảnh báo, bỏ 6 sự cố. Infiltration có 25 025 cảnh báo, bỏ 224 sự cố. Botnet ARES có 425 cảnh báo, bỏ 205 sự cố.

Một số nhận xét:
- Nhiều đợt DoS chủ yếu được nhận ra qua các luật bất thường TCP (`SURICATA STREAM …`) và luật SYN flood của nhóm, ít có luật nhận diện thẳng công cụ. Riêng DDoS LOIT có 20 cảnh báo `ET DOS Terse HTTP GET Likely AnonMafiaIC DDoS tool`, và Slowhttptest có `ET WEB_SERVER Unusually Fast HTTP Requests With Referer Url Matching DoS Tool`.
- Đợt quét cổng được nhận ra qua các luật `ET SCAN Suspicious inbound to <dịch vụ> port`, `ET SCAN Potential SSH/VNC Scan` và luật SYN flood của nhóm.

## Sự cố mơ hồ (cần nhóm quyết định)

Có 9 sự cố từ dải phía tấn công không khớp cặp 172.16.0.1 → 192.168.10.50 của khung nào. Hiện **không** đưa vào bộ. Giờ trong bảng là giờ CIC.

| Ngày | Cặp IP | Giờ CIC | Cảnh báo | Luật |
|---|---|---|---|---|
| Tư | 172.16.0.1 → 192.168.10.51 | 14:59 | 2 | GPL ICMP PING *NIX |
| Tư | 172.16.0.1 → 192.168.10.3 | 15:50–15:54 | 14 | SURICATA STREAM (CLOSEWAIT) FIN out of window |
| Năm | 172.16.0.1 → 192.168.10.51 | 13:16 | 3 | GPL ICMP PING *NIX |
| Năm | 172.16.0.1 → 192.168.10.51 | 13:21 | 2 | GPL ICMP PING *NIX |
| Năm | 172.16.0.1 → 192.168.10.51 | 14:00 | 7 | ET SCAN Potential VNC Scan, Suspicious inbound to MSSQL/Oracle |
| Sáu | 172.16.0.1 → 192.168.10.51 | 14:44 | 2 | GPL ICMP PING *NIX |
| Sáu | 172.16.0.2 → 192.168.10.51 | 14:50 | 5 | GPL ICMP PING Cisco Type.x |
| Sáu | 172.16.0.2 → 192.168.10.50 | 14:50 | 5 | GPL ICMP PING Cisco Type.x |
| Sáu | 172.16.0.1 → 192.168.10.51 | 14:51 | 2 | GPL ICMP PING *NIX |

Ba sự cố thứ Sáu lúc 14:44–14:51 nằm **trong** khung PortScan nhưng nhắm vào 192.168.10.51, hoặc đến từ 172.16.0.2, một IP tài liệu không nhắc tới. Rất có thể đây là một phần của đợt quét. Thứ Năm lúc 13:16–14:00 có ping và quét vào 192.168.10.51, ngay trước khung Infiltration, nhưng lịch không ghi đợt tấn công nào lúc đó. Nếu nhóm muốn, có thể gán các sự cố thứ Sáu là port_scan bằng cách thêm 192.168.10.51 vào `victims` và 172.16.0.2 vào `attackers` của khung PortScan trong `make_cicids.py`.

## Lệnh đã chạy

```bash
# 1. Suricata + ET Open
sudo apt-get install -y suricata          # 7.0.3
sudo suricata-update                      # ET Open cho 7.0.3
# cấu hình: suricata.yaml mặc định + suricata/suricata-cic.yaml.diff
# (HOME_NET 192.168.10.0/24, eve chỉ alert, thêm team-local.rules)

# 2. Từng file pcap (tải -> kiểm SHA-256 -> suricata -> lọc alert -> xóa pcap)
curl -L -C - -o Thursday-WorkingHours.pcap \
  https://huggingface.co/datasets/bencorn/CICIDS2017/resolve/main/pcaps/Thursday-WorkingHours.pcap
sha256sum Thursday-WorkingHours.pcap
sudo suricata -c suricata-cic.yaml -k none -r Thursday-WorkingHours.pcap -l out_thu --runmode autofp
# giữ các dòng event_type == "alert" của out_thu/eve.json -> alerts/alerts_thursday.json
# (làm tương tự cho Tuesday, Friday, Wednesday)

# 3-6. Gom, gán đáp án, lấy mẫu, thống kê
python lab/make_cicids.py \
  --alerts tuesday=data/cicids2017/alerts/alerts_tuesday.json \
  --alerts wednesday=data/cicids2017/alerts/alerts_wednesday.json \
  --alerts thursday=data/cicids2017/alerts/alerts_thursday.json \
  --alerts friday=data/cicids2017/alerts/alerts_friday.json \
  --outdir data/cicids2017

# Kiểm tra file đáp án đọc được (kết quả giả: mọi sự cố là benign)
python app/evaluate.py --labels data/cicids2017/labels_cic.json --run "All-benign=<file kết quả giả>"
# -> "Số sự cố có đáp án: 72 (benign: 60, port_scan: 5, dos: 4, web_attack: 2, ssh_bruteforce: 1)"
```

Chạy lại `make_cicids.py` với cùng 4 file alert sẽ ra đúng các file như trong repo (seed cố định, đã chạy hai lần để kiểm tra). Môi trường lúc dựng: Python 3.13, pandas 3.0.5. Đã thử lại với pandas 2.3.3 (bản trong venv của nhóm): ra giống hệt.

Chạy agent: `python agent/analyze_batch.py data/cicids2017/incidents_cic.json --lookup on -o <file>`. Để khỏi tốn lượt LLM cho 8 sự cố response (không được chấm: 22, 24, 26, 27, 40, 43, 74, 78), thêm `--ids` với 72 sự cố có đáp án:

```
--ids 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,23,25,28,29,30,31,32,33,34,35,36,37,38,39,41,42,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,64,65,66,67,68,69,70,71,72,73,75,76,77,79,80
```

## Hạn chế

- **Bộ luật khác lab:** Suricata 7.0.3 so với 8.0.8 của lab. ET Open năm 2026 có nhiều luật ra đời sau 2017; ví dụ một luật về polyfill.io năm 2024 cũng bắn trên lưu lượng 2017. Thiếu luật `LOCAL TEST ICMP`. `HOME_NET` đặt theo mạng của CIC.
- **Nhãn gốc của CIC-IDS2017 có lỗi đã được công bố:** Engelen, Rimmer & Joosen, "Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study" (IEEE SPW 2021), và Lanvin et al., "Errors in the CICIDS2017 dataset and the significant differences in detection performances it makes" (CRiSIS 2022). Họ chỉ ra lỗi trong file CSV nhãn và trong công cụ CICFlowMeter. Nhóm **không dùng** CSV nhãn của CIC mà gán theo lịch tấn công và IP như trên. Tuy vậy, lịch trong tài liệu chỉ chính xác tới phút và có chỗ lệch với dữ liệu: SSH-Patator kéo dài tới khoảng 15:10, quá 15:00.
- **Gán theo cặp IP:** mọi cảnh báo 172.16.0.1 → 192.168.10.50 trong khung đều được coi là tấn công, kể cả các cảnh báo bất thường TCP chung chung. Ngoài khung thì cặp này là benign.
- **Lệch lớp:** chỉ 12 sự cố tấn công, ssh_bruteforce chỉ có 1 và web_attack chỉ có 2. Kết quả theo từng loại có độ tin cậy thấp. Web brute force hoàn toàn không có cảnh báo (Suricata bỏ sót), nên không có trong bộ.
- **Benign** là lưu lượng của cả mạng văn phòng CIC (DNS, NTLM, các cảnh báo `SURICATA STREAM …`). Chúng rất khác các sự cố benign của lab.
- **DoS thứ Tư** bị gom: Slowhttptest và Hulk thành một sự cố 3 019 cảnh báo, vì các đợt chạy liền nhau và cách nhau dưới 5 phút.
