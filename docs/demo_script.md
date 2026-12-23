# Kịch bản demo phát lại (khoảng 5 phút)

Bản dự phòng khi demo trực tiếp (`pipeline/run_demo.py`) lỗi, mất mạng hoặc hết hạn mức Cloudflare.
Dữ liệu là kết quả thật của lab: 30 sự cố, 202 cảnh báo gốc, kết quả agent Lần 4 có tra cứu ATT&CK
(`data/results/cf_lab_lookup.json`). Không gọi LLM, không cần máy ảo.

## Chuẩn bị (trước giờ bảo vệ)

1. Mở 2 cửa sổ terminal ở thư mục `ids-agent`, bật venv.
2. Terminal 1: `python -m streamlit run app/dashboard.py`, mở trình duyệt, phóng to cửa sổ.
3. Kiểm tra công tắc **Tự làm mới mỗi 15 giây** đang bật.
4. Terminal 2 gõ sẵn (chưa Enter): `python app/demo_replay.py --hold 26,28,30 --every 20`

## Diễn biến

| Thời điểm | Thao tác | Nói gì |
|---|---|---|
| 0:00 | Enter ở terminal 2. Trang dashboard tự tải lại với 27 sự cố | "Pipeline đã gom 202 cảnh báo Suricata thành sự cố, agent đã phân tích và chờ người vận hành duyệt." |
| 0:20 | Chỉ 4 ô đầu trang và hàng đợi | "Hàng đợi xếp việc chờ duyệt và mức cao lên đầu. Phần lớn sự cố nhiễu (ICMP, cảnh báo giao thức) đã được agent gán bình thường, nên người vận hành chỉ phải xem vài sự cố." |
| 0:40 | Sự cố **#26** hiện ra, nhãn **Mới**, có thông báo | "Một đợt Hydra vừa được phát hiện. Suricata gọi là `ET SCAN ... SSH`, quy tắc từ khóa xếp nhầm thành quét cổng, còn agent nhận đúng là brute force SSH, T1110.001." |
| 1:00 | Bấm **Xem sự cố 26**. Chỉ đường nguồn → đích, cổng 22, 17 cảnh báo | "Đây là bằng chứng: IP Kali, cổng 22, 17 cảnh báo trong 2 phút." |
| 1:30 | Mở **Cảnh báo gốc từ eve.json (17)** | "Người vận hành đối chiếu được từng cảnh báo gốc, không phải tin AI mù quáng." |
| 1:50 | Kéo xuống **Việc cần làm nếu xác nhận**, bấm vào M1036 | "Biện pháp lấy từ dữ liệu ATT&CK qua công cụ tra cứu, có mã M và liên kết, không do LLM tự nghĩ." |
| 2:10 | Bấm **✓ Xác nhận kết luận** | "Chỉ khi người vận hành xác nhận thì kết luận mới chính thức; thời điểm duyệt được lưu lại." |
| 2:20 | Sự cố **#28** hiện ra, ô tô đỏ (mức cao) | "SYN flood bằng hping3 vào cổng 80, 27 cảnh báo. Agent chọn T1499.001 OS Exhaustion Flood, đúng theo trang ATT&CK." |
| 2:50 | Mở #28, chỉ dòng MITRE và liên kết attack.mitre.org | |
| 3:10 | Sự cố **#30** (sqlmap) hiện ra; mở, chỉ 24 cảnh báo (đứng đầu là `ET SCAN Sqlmap`), T1190 | "Tấn công web tự động bị phát hiện rất mạnh." |
| 3:40 | Chọn **Tất cả**, tìm `29`, mở sự cố #29 | "Trường hợp agent sai: SQLi time-based chỉ sinh cảnh báo `curl User-Agent`, giống hệt lưu lượng bình thường. Agent gán bình thường. Đây là lý do người vận hành vẫn có nút Bác bỏ." |
| 4:10 | Mở **Xem trang Thống kê** | "Theo loại, theo mức độ, tỷ lệ xác nhận/bác bỏ, thời gian xử lý trung bình khoảng 2 giây mỗi sự cố." |
| 4:30 | Chuyển sang slide kết quả (`docs/results_v1.md`) | "Trên 17 sự cố bình thường, chỉ Suricata cảnh báo cả 17; agent có tra cứu chỉ còn 2, giảm 88%." |

## Nếu có sự cố khi demo

- Dashboard không tự tải lại: bấm phím `R` trên trang, hoặc tắt rồi bật công tắc tự làm mới.
- Lỡ bấm sai Xác nhận/Bác bỏ: bấm **Đưa về chờ duyệt**.
- Muốn làm lại từ đầu: Ctrl+C ở terminal 2 rồi chạy lại lệnh, CSDL được tạo lại sạch.
- Không cần nhỏ giọt: `python app/demo_replay.py` nạp đủ 30 sự cố ngay.
