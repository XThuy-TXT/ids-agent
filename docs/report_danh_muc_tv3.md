# Danh mục (phần nội dung TV3) — chờ ghép với TV1/TV2

*Danh mục hình/bảng/từ viết tắt trong các mục TV3 viết (Mở đầu, 2.1, 2.2, 2.5, 3.4, 3.5.1–3.5.2). Số thứ tự đánh lại khi ghép bản đầy đủ.*

## Danh mục bảng biểu (phần TV3)

| Vị trí | Tên bảng |
|---|---|
| 2.1 | Yêu cầu chức năng của hệ thống |
| 2.2 | Các thành phần của hệ thống |
| 2.5 | Bảng `incidents` – sự cố do pipeline tạo ra |
| 2.5 | Bảng `analyses` – kết quả phân tích của agent |
| 2.5 | Bảng `alerts` – cảnh báo gốc của từng sự cố |
| 3.4 | Chức năng của dashboard và cách cài đặt |
| 3.5.1 | Phân bố đáp án của 30 sự cố lab |
| 3.5.2 | Kết quả 3 cấu hình trên 30 sự cố lab |
| 3.5.2 | Độ phủ theo loại tấn công |

## Danh mục hình vẽ (phần TV3)

| Vị trí | Tên hình | File |
|---|---|---|
| 2.2 | Kiến trúc tổng thể hệ thống | `docs/img/architecture.png` (nguồn `architecture.dot`) |
| 2.5 | Sơ đồ quan hệ cơ sở dữ liệu | `docs/img/tv3_quan_he.png` |
| 3.4 | Trang duyệt sự cố #28 với 27 cảnh báo và mức độ cao | `docs/img/tv3_duyet_28.png` |
| 3.4 | Bằng chứng và cảnh báo gốc của sự cố #26 | `docs/img/tv3_canh_bao_26.png` |
| 3.4 | Biện pháp giảm thiểu và liên kết ATT&CK của sự cố #26 | `docs/img/tv3_attck_26.png` |
| 3.4 | Sự cố #28 sau khi xác nhận | `docs/img/tv3_xac_nhan_28.png` |
| 3.4 | Hàng đợi khi #28 vừa xuất hiện trong chế độ phát lại | `docs/img/tv3_moi_28.png` |
| 3.4 | Thống kê sau khi xác nhận ba và bác bỏ hai kết luận | `docs/img/tv3_thong_ke.png` |
| 3.5.2 | So sánh 3 cấu hình trên dữ liệu lab | `docs/img/results_v1.png` |

## Từ viết tắt bổ sung (ngoài danh sách của TV1)

| Viết tắt | Nghĩa đầy đủ |
|---|---|
| SOC | Security Operations Center — trung tâm giám sát an ninh |
| ER | Entity–Relationship — thực thể liên kết |
| SQL | Structured Query Language |
| RAG | Retrieval-Augmented Generation (không dùng trong đề tài) |
| F1 | Trung bình điều hòa của độ chính xác và độ phủ |

## Tài liệu tham khảo bổ sung (phần TV3)

- Streamlit Inc. *Streamlit Documentation* — `st.fragment`, `st.dataframe`. https://docs.streamlit.io
- SQLite Consortium. *SQLite Documentation* — UPSERT, foreign keys. https://www.sqlite.org/docs.html
