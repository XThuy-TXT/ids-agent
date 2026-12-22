# 1.5. Công cụ và công nghệ sử dụng

| Công cụ / công nghệ | Vai trò trong đề tài |
|---|---|
| VirtualBox | Dựng lab mạng cô lập (mạng Host-only) gồm máy tấn công và máy nạn nhân |
| Kali Linux | Máy tấn công, chạy các công cụ mô phỏng tấn công |
| Ubuntu Server | Máy nạn nhân, chạy Suricata, SSH, DVWA (ứng dụng web dễ tổn thương) |
| Suricata (ET Open ruleset) | Hệ thống phát hiện xâm nhập, sinh log cảnh báo định dạng EVE JSON |
| Nmap, Hydra, hping3, sqlmap | Công cụ mô phỏng tấn công (quét cổng, dò mật khẩu SSH, DoS SYN Flood, SQL Injection) |
| Chrony | Đồng bộ thời gian giữa các máy trong lab, đảm bảo timestamp cảnh báo chính xác |
| Python | Ngôn ngữ chính xây dựng pipeline xử lý log và agent |
| pandas | Đọc, lọc và xử lý dữ liệu bảng từ log EVE JSON (module tiền xử lý) |
| SQLite | Cơ sở dữ liệu lưu trữ sự cố, cảnh báo gốc và kết quả phân tích của agent |
| Streamlit | Xây dựng dashboard trực quan hiển thị sự cố và kết quả phân tích |
| jq | Lọc, trích xuất log JSON theo điều kiện (phục vụ demo và kiểm thử) |
| Git / GitHub (Pull Request) | Quản lý mã nguồn và phối hợp làm việc nhóm 3 thành viên |
