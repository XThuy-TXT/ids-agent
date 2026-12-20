# IDS/IPS Log Analysis Agent

AI agent phân tích log Suricata, phát hiện và giải thích sự cố tấn công, ánh xạ sang MITRE ATT&CK.

## Cấu trúc
- `lab/` – cấu hình Suricata, ghi chú lab
- `pipeline/` – đọc eve.json, gom sự cố
- `agent/` – gọi LLM, prompt
- `app/` – CSDL SQLite, dashboard Streamlit
  - `constants.py` – bộ giá trị đã chốt (attack_type, severity, status)
  - `schema.sql` – định nghĩa bảng; sơ đồ ER ở `docs/er_diagram.md`
  - `db.py` – kết nối CSDL (bật foreign key), khởi tạo schema, tự thêm cột mới
  - `mitre.py` – tra cứu và kiểm tra mã MITRE technique/mitigation
  - `load_incidents.py`, `load_analyses.py` – nạp dữ liệu JSON
  - `queries.py` – truy vấn dùng chung, gồm `ip_history()` cho agent
  - `baseline_suricata.py` – cấu hình "chỉ Suricata" (không LLM) để so sánh
  - `evaluate.py` – chấm kết quả với đáp án, so sánh nhiều cấu hình
  - `dashboard.py` – trang duyệt sự cố; `pages/1_Thong_ke.py` – trang Thống kê
- `data/sample/` – dữ liệu mẫu
- `data/mitre/mitre_reference.json` – bảng tra cứu MITRE ATT&CK rút gọn
- `docs/` – schema, ghi chép

## Cài đặt và chạy (Windows)
```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt

python app\load_incidents.py --reset   # tạo lại CSDL theo schema mới + nạp incident
python app\load_analyses.py            # nạp kết quả phân tích (có kiểm tra MITRE)
python app\load_alerts.py data\sample\eve_sample.json   # nạp cảnh báo gốc để xem trong trang chi tiết
streamlit run app\dashboard.py
```
Chỉ cần `--reset` khi `schema.sql` thay đổi; các lần nạp sau chạy lại bao nhiêu lần cũng không bị nhân đôi dữ liệu.

Dashboard tự làm mới mỗi 15 giây khi CSDL có sự cố hoặc kết quả phân tích mới (tắt được bằng công tắc ở đầu trang). Sự cố mới có nhãn **Mới**; sự cố mức cao đang chờ duyệt được tô đỏ trong hàng đợi.

## Pipeline: từ eve.json đến sự cố
```powershell
# 1. lọc cảnh báo từ eve.json ra CSV
python pipeline\parse_eve.py data\sample\eve_sample.json -o data\alerts.csv
# 2. gom cảnh báo thành sự cố
python pipeline\group_incidents.py data\alerts.csv -o data\sample\incidents_lab.json --gap 5

python app\load_incidents.py data\sample\incidents_lab.json   # nạp vào CSDL
```
- `--gap`: số phút tối đa giữa hai cảnh báo liên tiếp trong cùng sự cố (mặc định 5). Ghi chú chọn ngưỡng: `docs/notes_pipeline.md`.

## Đánh giá: baseline và evaluate
```powershell
# Cấu hình "chỉ Suricata": suy loại tấn công từ tên luật
python app\baseline_suricata.py data\sample\incidents_fake.json -o data\results\baseline_fake.json

# Chấm một hoặc nhiều cấu hình (file .json kết quả hoặc CSDL .db)
python app\evaluate.py --labels data\sample\labels_fake.json `
    --run "Chỉ Suricata=data\results\baseline_fake.json" `
    --run "Agent=data\results\agent.json"

# Dữ liệu lab: đáp án theo đợt tấn công (labels_lab.json của TV1) cần thêm --incidents; ghi bảng cho báo cáo
python app\evaluate.py --labels data\labels_lab.json --incidents data\sample\incidents_lab.json `
    --run "Chỉ Suricata=data\results\baseline.json" `
    --run "Agent không tra cứu=data\results\agent_nolookup.json" `
    --run "Agent có tra cứu=data\results\agent_lookup.json" `
    --out docs\results_v1.md

# Lịch sử một IP nguồn (công cụ cho agent)
python app\queries.py 192.168.56.10 --before 5
```
Định dạng đáp án và kết quả: `docs/schema.md`.

## Thành viên
- TV1: lab, Suricata, pipeline
- TV2: LLM, agent
- TV3: CSDL, dashboard, tài liệu
