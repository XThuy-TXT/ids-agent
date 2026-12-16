# Kiểm thử pipeline với dữ liệu web giả lập

## Thông tin kiểm thử

- Ngày: 17/12/2026.
- Người thực hiện: TV1.
- Nguồn dữ liệu: JSON giả lập.
- Phạm vi: kiểm thử chức năng xử lý dữ liệu ngoại tuyến.

## Kết quả

| Chỉ số | Kết quả |
|---|---|
| Số bản ghi đầu vào | 3 |
| Số cảnh báo sau khi lọc | 2 |
| Số sự kiện thông thường bị loại | 1 |
| Số nhóm sự cố | 1 |
| Số dòng bị bỏ qua khi gom nhóm | 0 |
| Cổng đích | 80 |
| Khoảng cách giữa hai cảnh báo | 2 giây |

## Kết luận

parse_eve.py và group_incidents.py xử lý đúng
dữ liệu web giả lập và xuất đúng định dạng sự cố.

Bài kiểm thử không thực hiện SQL Injection thực tế
và không đánh giá khả năng phát hiện của Suricata.