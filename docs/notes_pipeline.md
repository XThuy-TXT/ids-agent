# Ghi chú kiểm thử Pipeline

## 1. Kiểm thử ngưỡng gom nhóm 5 phút

- Ngày thực hiện: 17/12/2026.
- Người thực hiện: TV1.
- Chương trình: pipeline/group_incidents.py.
- Nguồn dữ liệu: CSV giả lập.
- Tổng cảnh báo đầu vào: 5.

## 2. Kết quả kiểm thử

| Trường hợp | Kết quả mong đợi | Thực tế |
|---|---|---|
| Khoảng cách 4 phút 59 giây | Cùng nhóm | Đạt |
| Khoảng cách đúng 5 phút | Cùng nhóm | Đạt |
| Khoảng cách 5 phút 1 giây | Tách nhóm | Đạt |
| Khác IP nguồn | Tách nhóm | Đạt |

## 3. Thống kê đầu ra

- Tổng số nhóm sự cố: 3.
- Tổng số cảnh báo: 5.
- Số dòng bị bỏ qua: 0.
- Ngưỡng kiểm thử: 5 phút.

## 4. Kết luận

Thuật toán gom nhóm hoạt động đúng theo cặp IP
và khoảng cách giữa các cảnh báo liên tiếp.

Chương trình không tách nhóm khi khoảng cách
đúng 5 phút, chỉ tách khi vượt quá 5 phút.

Chưa thực hiện so sánh ngưỡng 2, 5 và 10 phút
trên bộ dữ liệu thực nghiệm có đáp án.