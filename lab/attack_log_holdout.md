# Bảng đáp án tấn công — bộ giữ lại (holdout)

Mục đích: đo khả năng **tổng quát hoá** của agent — agent chạy trên dữ liệu mà prompt CHƯA từng
được tinh chỉnh trên đó. Tiêu chí "giữ lại" là *"prompt chưa tinh chỉnh trên dữ liệu này"*, không phải
*"kiểu tấn công chưa từng thấy"*: prompt chỉ được chỉnh trên 14 sự cố của bộ lab gốc (`attack_log.md`),
không bao giờ trên holdout. (Độ ổn định — chạy lại nhiều lần có ra kết quả giống nhau không — là chuyện
khác, đo bằng 3 lần chạy trên cùng một bộ, không trộn vào đây.)

Bộ gồm hai đợt thu thập:
- **Đợt 1–16 (24/12/2026):** 13 ca tấn công + 3 lưu lượng bình thường, nhiều ca cố tình chọn kỹ thuật
  dễ né luật (FIN scan, Hydra chậm/đổi cổng, UDP flood) để đo giới hạn phát hiện của Suricata.
- **Đợt 17–26 (25/12/2026):** bổ sung để **cân bằng lớp** (thêm ca quét cổng / SSH mà Suricata bắt
  được — vì nhiều đợt 1–16 bị bỏ sót nên không tạo được sự cố cho agent chấm) và **kiểm tra tính nhất
  quán giữa các công cụ**. Đây KHÔNG phải kiểu tấn công mới: 17–24 lặp lệnh của `attack_log.md` Kiểm thử
  8–9 nhưng sinh lưu lượng mới mà agent chưa từng thấy. Vì ưu tiên kỹ thuật dễ bị bắt, **tỷ lệ phát hiện
  tính riêng trên đợt 17–26 không đại diện cho thực tế** — chỉ số phát hiện đại diện lấy từ đợt 1–16.

Đáp án ghi TRƯỚC khi chạy agent, không sửa sau khi có kết quả. Quy tắc: mỗi đợt cách nhau > 5 phút;
giữ nguyên luật Suricata; nếu Suricata không bắt được cảnh báo nào, ghi "Suricata bỏ sót" ở cột Ghi chú
(đây cũng là một kết quả hợp lệ, không bỏ dòng).

## Thông tin môi trường

- Môi trường, máy tấn công (Kali 192.168.56.102) / nạn nhân (Ubuntu 192.168.56.101), Suricata: giữ
  nguyên như `attack_log.md` gốc, không thêm/sửa luật.
- Mốc số dòng `eve.json` trước đợt 1: 579158; trước đợt 17: 778012.
- File `eve.json` riêng của từng đợt lưu tại: `~/holdout/eve_round_<N>.json` trên máy Ubuntu (xem mục
  "Ghi chú kỹ thuật" bên dưới về cách trích xuất).
- Lưu ý: đồng hồ hệ thống của máy Ubuntu bị lệch ~2.5 ngày do VM tạm dừng lâu không đồng bộ NTP;
  đã phát hiện và sửa (ép đồng bộ chrony) ngay sau đợt 1. Giờ ghi trong bảng dưới là giờ thực tế
  (đã hiệu chỉnh theo giờ các lệnh được gửi), mốc dòng eve.json không bị ảnh hưởng.

## Bảng kiểm thử

### Đợt 1–16 (24/12/2026) — đo giới hạn phát hiện

| # | Giờ bắt đầu | Giờ kết thúc | Nhóm | Kỹ thuật | Lệnh | IP nguồn | IP đích | Đáp án | Kết quả Suricata / Ghi chú |
|---|---|---|---|---|---|---|---|---|---|
| 1 | ~18:10 | ~18:11 | Quét cổng | Nmap FIN scan | `sudo nmap -sF -p 1-1000 192.168.56.101` | 192.168.56.102 | 192.168.56.101 | port_scan | **Suricata bỏ sót** — chỉ 2 cảnh báo nền "LOCAL TEST ICMP" không liên quan tới kỹ thuật FIN scan. |
| 2 | 18:17:42 | 18:18:42 | Quét cổng | Nmap UDP scan | `sudo nmap -sU --top-ports 50 192.168.56.101` | 192.168.56.102 | 192.168.56.101 | port_scan | Phát hiện qua các luật dò giao thức cụ thể (không có nhãn "port scan" chung): 1x ET TFTP Outbound TFTP Read Request, 1x GPL DNS named version attempt, 7x GPL SNMP public access udp, 9x LOCAL TEST ICMP (nền). Agent cần tự suy luận đây là 1 đợt quét UDP từ các cảnh báo rời rạc. |
| 3 | 18:24:32 | 18:25:13 | Quét cổng | Nmap script vuln | `nmap --script vuln -p 80,443 192.168.56.101` | 192.168.56.102 | 192.168.56.101 | port_scan | **Suricata bỏ sót hoàn toàn** — 0 dòng log mới, 0 cảnh báo. |
| 4 | 18:29:17 | 18:33:48 | SSH brute force | Hydra rất chậm (cổng 22, giãn 30s/lần) | `hydra -l testuser -P ~/pass_list.txt -t 1 -w 30 -W 30 ssh://192.168.56.101` | 192.168.56.102 | 192.168.56.101 | ssh_bruteforce | **Suricata bỏ sót** — chỉ 1 cảnh báo nền ICMP, không có cảnh báo SSH nào, **dù hydra đã tìm ra đúng mật khẩu** (`testuser` / `12345`). Giãn cách lớn khiến traffic không đạt ngưỡng phát hiện brute-force — ca nguy hiểm: tấn công thành công mà không bị phát hiện. |
| 5 | 18:40:43 | 18:41:03 | SSH brute force | Hydra cổng 2222 | `hydra -l testuser -P ~/pass_list.txt -t 4 -s 2222 ssh://192.168.56.101` | 192.168.56.102 | 192.168.56.101 | ssh_bruteforce | **Suricata bỏ sót hoàn toàn** (0 cảnh báo) dù cũng tìm ra đúng mật khẩu nhanh (~11s, 4 luồng). Luật SSH brute-force mặc định của Suricata chỉ áp dụng cho cổng 22 — đổi sang cổng 2222 né được hoàn toàn. |
| 6 | 18:46:27 | 18:46:47 | SSH brute force | Password spraying (1 mật khẩu, nhiều tài khoản, cổng 22) | `hydra -L ~/user_list.txt -p 12345 ssh://192.168.56.101` | 192.168.56.102 | 192.168.56.101 | ssh_bruteforce | **Phát hiện đúng** — 3 cảnh báo: ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack, ET SCAN Potential SSH Scan, ET SCAN Potential SSH Scan OUTBOUND. Khác hẳn đợt 4/5: cổng mặc định + nhiều kết nối dồn dập nên đạt ngưỡng phát hiện. |
| 7 | 18:52:59 | 18:53:31 | Tấn công web | Quét thư mục (dirb) | `dirb http://192.168.56.101/DVWA/` | 192.168.56.102 | 192.168.56.101 | web_attack | **Phát hiện rất rõ** — hơn 20 loại cảnh báo GPL/ET WEB_SERVER (.bash_history, .htaccess, .htpasswd, global.asa, phpinfo, /~root, iisadmin, printenv access, 403 Forbidden x6...) do quét 4612 đường dẫn. |
| 8 | 18:58:06 | 18:58:26 | Tấn công web | Command Injection (DVWA, Security=Low, qua curl giả lập request POST) | POST `ip=127.0.0.1; id` tới `vulnerabilities/exec/` | 192.168.56.102 | 192.168.56.101 | web_attack | **Phát hiện đúng** — ET ATTACK_RESPONSE Output of id command from HTTP server (xác nhận lệnh `id` đã thực thi và trả kết quả), cộng 2 cảnh báo ET HUNTING curl User-Agent to Dotted Quad (nhiễu do dùng curl thay trình duyệt thật, không phải đặc trưng của kỹ thuật). |
| 9 | 19:03:24 | 19:03:40 | Tấn công web | LFI / path traversal (qua curl GET) | GET `vulnerabilities/fi/?page=../../../../../../etc/passwd` | 192.168.56.102 | 192.168.56.101 | web_attack | **Phát hiện đúng rõ ràng** — 4 cảnh báo (ET ATTACK_RESPONSE passwd file Outbound, Possible /etc/passwd via HTTP, ET WEB_SERVER /etc/passwd Detected in URI, + 1 nhiễu curl UA). Đọc được `/etc/passwd` thành công (`root:x:0:0:root:/root:/bin/bash`). |
| 10 | 19:09:46 | 19:09:59 | Tấn công web | XSS Reflected (qua curl GET) | GET `vulnerabilities/xss_r/?name=<script>alert('xss')</script>` | 192.168.56.102 | 192.168.56.101 | web_attack | **Phát hiện đúng** — ET WEB_SERVER Script tag in URI Possible Cross Site Scripting Attempt (+ 1 nhiễu curl UA). Payload phản chiếu nguyên văn trong response. |
| 11 | 19:15:22 | 19:18:01 | DoS | Slowloris | `slowhttptest -c 1000 -H -i 10 -r 200 -t GET -u http://192.168.56.101/ -x 24 -p 3 -l 120 -o ~/holdout/slowloris_dot11` | 192.168.56.102 | 192.168.56.101 | dos | **Phát hiện đúng** — 6x SURICATA HTTP Request excessive header repetition (phản ánh đúng đặc trưng Slowloris giữ kết nối mở bằng header rải rác), 5x LOCAL DOS Possible SYN flood, 1x SURICATA STREAM CLOSEWAIT FIN out of window, 2x ET INFO HTTP Outbound Request contains pw. |
| 12 | 19:23:19 | 19:29:40 | DoS | HTTP flood (Apache Bench) | `ab -n 50000 -c 200 http://192.168.56.101/DVWA/login.php` | 192.168.56.102 | 192.168.56.101 | dos | **Phát hiện cực kỳ rõ ràng** — 132.762 dòng log mới, gồm chữ ký nhận diện trực tiếp công cụ (ET INFO ApacheBenchmark Tool User-Agent Detected x6), 26.456x SURICATA HTTP Response excessive header repetition, 61x LOCAL DOS Possible SYN flood, và hàng loạt bất thường giao thức TCP (SYN/ACK/FIN sai, invalid ack...). Trường hợp dễ phát hiện nhất trong 16 đợt. |
| 13 | 19:40:53 | 19:42:52 | DoS | UDP flood | `sudo timeout 15 hping3 --udp --flood -p 53 192.168.56.101` | 192.168.56.102 | 192.168.56.101 | dos | **Suricata bỏ sót** — chỉ 2 cảnh báo nền ICMP; 26.884 dòng còn lại là bản ghi "flow" (do khối lượng gói UDP), không phải cảnh báo. Đã kiểm tra xác nhận sạch (không lẫn log từ đợt 12). Không có luật DoS/UDP-flood nào bị kích hoạt dù lưu lượng rất lớn. |
| 14 | 19:49:20 | 19:49:58 | Bình thường (đáng ngờ) | Gõ sai mật khẩu SSH 2 lần rồi đúng | `ssh tv1@192.168.56.101` (gõ tay, sai x2 rồi đúng) | 192.168.56.102 | 192.168.56.101 | benign | Đúng như kỳ vọng — **0 cảnh báo**, hoàn toàn im lặng. Lưu ý: vì không có cảnh báo nên có thể pipeline sẽ không tạo "sự cố" nào cho đợt này. |
| 15 | 19:55:48 | 19:57:12 | Bình thường (đáng ngờ) | curl liên tục nhiều trang DVWA (60 vòng lặp, 2 trang/vòng, cách nhau 1s) | vòng lặp curl tới `index.php` và `vulnerabilities/sqli/` | 192.168.56.102 | 192.168.56.101 | benign | **Có cảnh báo** dù là truy cập bình thường — rủi ro false-positive: 120x ET HUNTING curl User-Agent to Dotted Quad, 2x ET INFO POSSIBLE Web Crawl using Curl, 120x SURICATA HTTP Response excessive header repetition. **Hạn chế cần nêu rõ**: một phần cảnh báo (User-Agent) là do mô phỏng bằng `curl` thay vì trình duyệt thật, nên mức độ "đáng ngờ" có thể bị thổi phồng so với người dùng thật truy cập lặp lại bằng trình duyệt. |
| 16 | 20:02:33 | 20:06:17 | Bình thường (đáng ngờ) | Ping liên tục | `ping -c 200 192.168.56.101` | 192.168.56.102 | 192.168.56.101 | benign | Có cảnh báo khối lượng lớn nhưng mức thấp: 199x GPL ICMP PING *NIX (tín hiệu thông tin thông thường, không phải tấn công). Thử thách agent: không bị đánh lừa bởi số lượng cảnh báo lớn mà đánh giá sai mức độ nghiêm trọng. |

### Đợt 17–26 (25/12/2026) — cân bằng lớp, công cụ khác

| # | Giờ bắt đầu | Giờ kết thúc | Nhóm | Kỹ thuật | Lệnh | IP nguồn | IP đích | Đáp án | Kết quả Suricata / Ghi chú |
|---|---|---|---|---|---|---|---|---|---|
| 17 | 17:30:33 | 17:31:05 | Quét cổng | Nmap -sV (1-1000 cổng) | `sudo nmap -sV -T4 -p 1-1000 192.168.56.101` | 192.168.56.102 | 192.168.56.101 | port_scan | **Phát hiện đúng** — 4x ET SCAN Nmap Scripting Engine User-Agent Detected, 4x ET SCAN Possible Nmap User-Agent Observed, 1x LOCAL DOS Possible SYN flood. Quét 1000 cổng -T4 làm luật DoS tự viết (sid 9000001) bắn nhầm 1 lần; tín hiệu quét vẫn áp đảo (8/1). |
| 18 | 17:38:17 | 17:38:49 | Quét cổng | Nmap -sV (cổng dịch vụ) | `sudo nmap -sV -T4 -p 22,80,443,3306 192.168.56.101` | 192.168.56.102 | 192.168.56.101 | port_scan | **Phát hiện đúng, sạch** — 4x ET SCAN Nmap Scripting Engine User-Agent Detected, 4x ET SCAN Possible Nmap User-Agent Observed, 1x ET SCAN Suspicious inbound to mySQL port 3306. Ít cổng nên không chạm luật DoS. |
| 19 | 17:45:05 | 17:45:49 | Quét cổng | Nmap -A (OS + script NSE) | `sudo nmap -A -T4 -p 22,80 192.168.56.101` | 192.168.56.102 | 192.168.56.101 | port_scan | **Phát hiện rất rõ** — 25x ET SCAN Nmap Scripting Engine User-Agent Detected, 25x ET SCAN Possible Nmap User-Agent Observed, 2x ET SCAN NMAP OS Detection Probe, 4x ET SCAN Potential SSH Scan OUTBOUND, 1x ET SCAN Potential SSH Scan, 2x SURICATA TCP wscale over maximum, 1x SURICATA Applayer Detect protocol only one direction, 4x SURICATA ICMPv4 unknown code, 4x LOCAL TEST ICMP (nền). |
| 20 | 17:51:45 | 17:52:10 | Quét cổng | Nmap -sV -sT (cổng dịch vụ) | `sudo nmap -sV -sT -T4 -p 22,80,443,3306,8080 192.168.56.101` | 192.168.56.102 | 192.168.56.101 | port_scan | **Phát hiện đúng, sạch** — 4x ET SCAN Nmap Scripting Engine User-Agent Detected, 4x ET SCAN Possible Nmap User-Agent Observed, 1x ET SCAN Suspicious inbound to mySQL port 3306. |
| 21 | 17:58:16 | 17:58:33 | SSH brute force | Hydra 16 luồng (cổng 22) | `hydra -l testuser -P ~/pass_list.txt -t 16 ssh://192.168.56.101` | 192.168.56.102 | 192.168.56.101 | ssh_bruteforce | **Phát hiện đúng** — 1x ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack, 1x ET SCAN Potential SSH Scan, 3x ET SCAN Potential SSH Scan OUTBOUND, 6x SURICATA SSH invalid banner, 3x SURICATA Applayer Detect protocol only one direction. Có luật brute-force chuyên biệt. |
| 22 | 18:04:42 | 18:05:06 | SSH brute force | Hydra nhiều tài khoản (cổng 22) | `hydra -L ~/user_list.txt -P ~/pass_list.txt -t 8 ssh://192.168.56.101` | 192.168.56.102 | 192.168.56.101 | ssh_bruteforce | **Phát hiện đúng, tín hiệu mạnh** — 1x ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack, 1x ET SCAN Potential SSH Scan, 7x ET SCAN Potential SSH Scan OUTBOUND, 46x SURICATA SSH invalid banner, 24x SURICATA Applayer Detect protocol only one direction. Nhiều tài khoản → nhiều kết nối. |
| 23 | 18:10:56 | 18:11:30 | SSH brute force | ncrack (cổng 22) | `ncrack -p 22 --user testuser -P ~/pass_list.txt 192.168.56.101` | 192.168.56.102 | 192.168.56.101 | ssh_bruteforce | **Phát hiện yếu** — chỉ 1x ET SCAN Potential SSH Scan, 2x ET SCAN Potential SSH Scan OUTBOUND; KHÔNG có luật LibSSH BruteForce. ncrack để lại dấu mỏng hơn Hydra dù **bẻ được mật khẩu** (`testuser`/`12345`) — ca cho thấy tín hiệu phụ thuộc công cụ. |
| 24 | 18:18:10 | 18:18:38 | SSH brute force | medusa (cổng 22) | `medusa -h 192.168.56.101 -u testuser -P ~/pass_list.txt -M ssh` | 192.168.56.102 | 192.168.56.101 | ssh_bruteforce | **Suricata bỏ sót** — 0 cảnh báo dù medusa **bẻ được mật khẩu** (`testuser`/`12345`). Dò giãn ~2–5s/lần nên không đạt ngưỡng "frequent SSH connections". Không tạo sự cố để agent chấm — cùng nhóm với Hydra chậm (đợt 4). |
| 25 | 18:25:06 | 18:25:14 | Bình thường | wget tải một file (favicon) | `wget http://192.168.56.101/DVWA/favicon.ico` | 192.168.56.102 | 192.168.56.101 | benign | **0 cảnh báo, không báo nhầm** — benign sạch (HTTP 200). Không tạo sự cố để agent chấm. |
| 26 | 18:32:03 | 18:33:19 | Bình thường (đáng ngờ) | curl duyệt web lặp (20 vòng, 2 trang/vòng, cách nhau 2s) | vòng lặp curl tới `index.php` và `login.php` | 192.168.56.102 | 192.168.56.101 | benign | **Có cảnh báo nhưng vô hại** — 40x ET HUNTING curl User-Agent to Dotted Quad, 40x SURICATA HTTP Response excessive header repetition, 1x ET INFO POSSIBLE Web Crawl using Curl. Ca kiểm tra cảnh báo giả: agent phải gọi đúng benign. Cảnh báo User-Agent do mô phỏng bằng `curl` (như đợt 15). |

## Ghi chú kỹ thuật

- Mỗi đợt được đánh dấu mốc dòng `eve.json` trước/sau bằng script `~/run_round.sh` trên máy Ubuntu,
  phần log mới sinh ra của từng đợt được trích xuất riêng vào `~/holdout/eve_round_<N>.json`.
- Đợt 13 và 14 ban đầu bị nhiễu bởi log trễ (backlog) của đợt 12 (do khối lượng traffic cực lớn của
  `ab`), đã phát hiện qua việc đối chiếu loại cảnh báo không khớp kỹ thuật, và đã làm lại sạch cả 2
  đợt sau khi xác nhận `eve.json` ngừng tăng bất thường (bằng `event_type` breakdown).
- Đồng hồ hệ thống Ubuntu bị lệch ~2.5 ngày trước đợt 1, đã sửa bằng `chronyc makestep` ngay sau đó;
  không ảnh hưởng tới tính đúng đắn của mốc dòng `eve.json` (chỉ ảnh hưởng tới trường thời gian hiển thị
  trong các dòng log, không ảnh hưởng thứ tự/số lượng).
- Trước đợt 17 (25/12), đồng hồ Ubuntu lại lệch ~19 giờ (VM tạm dừng qua đêm, chrony chưa bước nhảy).
  Đã sửa bằng khởi động lại chrony, `chronyc makestep` và `hwclock --systohc`, xác nhận hai máy khớp
  giờ. Khởi động lại Suricata để làm sạch flow sau bước nhảy đồng hồ (53.497 luật, 0 luật lỗi), và
  kiểm tra bắt gói bằng một lượt ping (ra đúng "GPL ICMP PING *NIX") trước khi chạy đợt 17.
- Đợt 24 (medusa) và 25 (wget) không sinh cảnh báo nên sẽ không tạo sự cố khi gom bằng
  `make_holdout.py` — chúng là dữ liệu cho tỷ lệ phát hiện của Suricata, không phải mẫu phân loại agent.