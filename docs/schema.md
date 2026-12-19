# Định dạng dữ liệu

## 1. Sự cố (Incident) – pipeline tạo ra, agent đọc vào

| Trường | Kiểu | Mô tả |
|---|---|---|
| incident_id | int | ID duy nhất |
| src_ip | string | IP nguồn |
| dst_ip | string | IP đích |
| start | ISO8601 | Thời điểm cảnh báo đầu (lưu trong CSDL là cột `start_time`) |
| end | ISO8601 | Thời điểm cảnh báo cuối (lưu trong CSDL là cột `end_time`) |
| alert_count | int | Số cảnh báo trong cụm (≥ 0) |
| signatures | string[] | Danh sách tên luật |
| dest_ports | int[] | Các cổng đích bị nhắm (rỗng với ICMP) |
| context | object | *Tùy chọn.* Ngữ cảnh thêm do pipeline sinh ra để agent/LLM phân tích (xem dưới) |

`signatures` sắp theo số lần xuất hiện giảm dần.

Các khóa trong `context` (do `pipeline/grouper.py` tạo):

| Khóa | Mô tả |
|---|---|
| signature_counts | {tên luật: số alert} |
| signature_ids | Danh sách SID |
| categories | Phân loại của Suricata (vd "Web Application Attack") |
| max_severity | Mức nghiêm trọng cao nhất theo Suricata: 1 = cao nhất, 3 = thấp nhất |
| protocols, app_protos | Giao thức tầng 4 và tầng ứng dụng |
| actions | {"allowed": n, "blocked": m} – "blocked" khi Suricata chạy IPS và đã drop |
| distinct_src_ports | Số cổng nguồn khác nhau |
| duration_seconds | Thời lượng sự cố |
| http_urls, http_user_agents, http_hostnames | Tối đa 5 mẫu mỗi loại |

**Cách gom sự cố:** các alert cùng cặp (src_ip, dst_ip) thuộc một sự cố nếu khoảng cách
giữa hai alert liên tiếp ≤ `--window` giây (mặc định 300). Vượt quá thì mở sự cố mới.

Ví dụ:
```json
{
  "incident_id": 12,
  "src_ip": "192.168.56.10",
  "dst_ip": "192.168.56.20",
  "start": "2026-11-20T09:01:00",
  "end": "2026-11-20T09:03:30",
  "alert_count": 340,
  "signatures": ["ET SCAN Nmap Scripting Engine"],
  "dest_ports": [22, 80, 443]
}
```

## 2. Kết quả agent (Analysis) – agent/baseline ghi ra, CSDL/dashboard/evaluate đọc vào

**Giá trị đã chốt (kế hoạch tuần 2 #2)**, khai báo trong `app/constants.py` và ràng buộc CHECK của `app/schema.sql`:

- `attack_type`: `port_scan`, `ssh_bruteforce`, `web_attack`, `dos`, `benign`
- `severity`: `low`, `medium`, `high`
- `status`: `pending`, `confirmed`, `rejected`

Không dùng các tên cũ `brute_force`, `other`, `web_scan`, `critical`. `evaluate.py` tạm đổi `brute_force → ssh_bruteforce`,
`other → benign` và in cảnh báo; `load_analyses.py` từ chối bản ghi có giá trị ngoài bộ đã chốt.

| Trường | Kiểu | Bắt buộc | Mô tả |
|---|---|---|---|
| incident_id | int | có | Khóa ngoại tới incident; mỗi incident chỉ có **1** analysis (UNIQUE) |
| attack_type | string | có | Một trong bộ đã chốt ở trên |
| severity | string | có | `low` / `medium` / `high` |
| attack_technique | string \| null | không | Mã MITRE ATT&CK, vd `T1046`, `T1110.001`. **`null` khi `benign`** |
| mitigation_ids | string[] | không | Mã ATT&CK `M10xx` lấy từ kết quả tra cứu (tuần 2 #3); **phải thuộc danh sách mitigation của technique** |
| mitigation | string | không | Biện pháp xử lý dạng chữ do agent viết, dựa trên các mitigation đã tra |
| explanation | string | không | Giải thích của agent |
| model | string | không | Model hoặc cấu hình sinh kết quả, vd `openai/gpt-oss-20b`, `baseline-suricata` |
| processing_ms | int | không | Thời gian xử lý một sự cố, mili-giây (tuần 3). Đo bằng `time.perf_counter()` |
| status | string | không | `pending` (mặc định) / `confirmed` / `rejected` – do người vận hành cập nhật |

Các cột chỉ có trong CSDL (tự sinh): `analysis_id`, `created_at`, `reviewed_at`. Sơ đồ ER: `docs/er_diagram.md`.

Ví dụ:
```json
{
  "incident_id": 12,
  "attack_type": "port_scan",
  "severity": "medium",
  "attack_technique": "T1046",
  "mitigation_ids": ["M1031", "M1030", "M1042"],
  "mitigation": "Đóng cổng không cần thiết, bật IPS chặn IP quét, phân vùng mạng.",
  "explanation": "Một IP quét nhiều cổng dịch vụ trong thời gian ngắn...",
  "model": "openai/gpt-oss-20b",
  "processing_ms": 1840,
  "status": "pending"
}
```

## 3. Đáp án (labels) – dùng cho `app/evaluate.py`

Hai dạng, `evaluate.py` tự nhận biết:

1. **Theo từng sự cố** (`data/sample/labels_fake.json`):
   ```json
   [{"incident_id": 1, "attack_type": "port_scan", "attack_technique": "T1046"},
    {"incident_id": 6, "attack_type": "benign", "attack_technique": null}]
   ```
2. **Theo đợt tấn công** (`data/labels_lab.json` do `lab/make_labels.py` của TV1 sinh ra), chạy kèm `--incidents`:
   ```json
   [{"src_ip": "192.168.56.102", "dst_ip": "192.168.56.101",
     "start": "2026-12-03T17:36:32", "end": "2026-12-03T17:38:58",
     "attack_type": "port_scan", "attack_technique": "T1046"}]
   ```
   Một sự cố nhận đáp án của đợt có cùng cặp IP và khoảng thời gian chồng lên nhau (chồng nhiều nhất nếu khớp nhiều đợt).
   Sự cố không khớp đợt nào được tính là `benign` (cảnh báo giả). Cũng nhận tên trường `start_time`/`end_time`, `dest_ip`.

Mã technique được chấm theo **kỹ thuật gốc**: `T1110.001` khớp `T1110`.

## 4. Kiểm tra MITRE

- Bảng tra cứu: `data/mitre/mitre_reference.json` (technique → tên, tactic, danh sách mitigation hợp lệ).
- Hàm kiểm tra: `app/mitre.py` → `validate_analysis(technique, mitigation_ids)`.
- `load_analyses.py` bỏ qua bản ghi có mã technique không có trong bảng tra cứu, hoặc mitigation không thuộc technique đó.
- Khi TV2 có `agent/techniques.json` (tuần 2 #11) nên gộp vào một nguồn chung với `mitre_reference.json`.

Ánh xạ đang dùng trong dữ liệu mẫu và `baseline_suricata.py`:

| attack_type | Technique | Mitigation |
|---|---|---|
| port_scan | T1046 Network Service Discovery | M1031, M1030, M1042 |
| ssh_bruteforce | T1110 Brute Force | M1036, M1032, M1027 |
| web_attack | T1190 Exploit Public-Facing Application | M1050, M1051, M1016 |
| dos | T1498 Network Denial of Service | M1037 |
| benign | – | – |

## Quy ước
- Timestamp ISO 8601, không timezone (giờ của máy chạy Suricata).
- attack_technique theo MITRE ATT&CK Enterprise.
