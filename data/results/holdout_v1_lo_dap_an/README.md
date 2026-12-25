# KHÔNG DÙNG các kết quả agent trong thư mục này

Các lần chạy `holdout_cf_*` (24–25/12/2026, đợt 1–16) dùng file sự cố có trường `role`
(attack / benign / response) và `round`. Agent nhận nguyên sự cố nên đã thấy đáp án.
Con số "đúng loại 15/15, báo nhầm 0/7" vì vậy không hợp lệ.

- Baseline từ khóa không bị ảnh hưởng (chỉ đọc tên luật).
- Đã sửa trong `lab/make_holdout.py`: `incidents_holdout.json` không còn `role`/`round`;
  bản có hai trường này nằm ở `incidents_holdout_annotated.json`, không đưa cho agent.
- Kết quả thay thế: `data/results/holdout_v2_*` (33 sự cố, đợt 1–26).
- Bộ lab và CIC-IDS2017 không có hai trường này nên không bị ảnh hưởng.
