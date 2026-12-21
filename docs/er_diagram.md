# Sơ đồ ER – CSDL `app/ids.db` (báo cáo mục 2.5)

Ba bảng. `incidents` – `analyses` quan hệ **1 – 0..1**: mỗi sự cố có tối đa một kết quả phân tích hiện hành
(`analyses.incident_id` là khóa ngoại và UNIQUE). Xóa sự cố thì kết quả phân tích bị xóa theo (ON DELETE CASCADE).
`incidents` – `alerts` quan hệ **1 – n**: các cảnh báo gốc Suricata thuộc sự cố (tuần 4).

GitHub và VS Code (tiện ích Markdown Preview Mermaid) vẽ trực tiếp khối dưới đây.
Để xuất ảnh cho báo cáo: dán khối `mermaid` vào https://mermaid.live, hoặc dán khối `dbml` vào https://dbdiagram.io.

```mermaid
erDiagram
    incidents ||--o| analyses : "được phân tích bởi"
    incidents ||--o{ alerts : "gồm các cảnh báo"

    incidents {
        INTEGER incident_id PK
        TEXT    src_ip       "IP nguồn"
        TEXT    dst_ip       "IP đích"
        TEXT    start_time   "ISO 8601"
        TEXT    end_time     "ISO 8601, >= start_time"
        INTEGER alert_count  ">= 0"
        TEXT    signatures   "JSON: tên luật Suricata"
        TEXT    dest_ports   "JSON: cổng đích"
        TEXT    context      "JSON: ngữ cảnh từ pipeline"
    }

    analyses {
        INTEGER analysis_id PK
        INTEGER incident_id FK "UNIQUE"
        TEXT    attack_type      "port_scan | ssh_bruteforce | web_attack | dos | benign"
        TEXT    severity         "low | medium | high"
        TEXT    attack_technique "mã ATT&CK, vd T1046; NULL nếu benign"
        TEXT    mitigation_ids   "JSON: mã M10xx"
        TEXT    mitigation       "biện pháp dạng chữ"
        TEXT    explanation      "giải thích của agent"
        TEXT    model            "model / cấu hình"
        INTEGER processing_ms    "thời gian xử lý"
        TEXT    status           "pending | confirmed | rejected"
        TEXT    created_at
        TEXT    reviewed_at      "lúc người vận hành duyệt"
    }

    alerts {
        INTEGER alert_id PK
        INTEGER incident_id FK
        TEXT    ts           "ISO 8601, giờ VN"
        TEXT    src_ip
        INTEGER src_port
        TEXT    dest_ip
        INTEGER dest_port
        TEXT    proto
        INTEGER signature_id "SID luật Suricata"
        TEXT    signature
        TEXT    category
        INTEGER severity     "1 cao nhất .. 4"
    }
```

```dbml
Table incidents {
  incident_id integer [pk]
  src_ip text [not null]
  dst_ip text [not null]
  start_time text [not null, note: 'ISO 8601']
  end_time text [not null, note: '>= start_time']
  alert_count integer [not null, note: '>= 0']
  signatures text [not null, note: 'JSON array']
  dest_ports text [not null, note: 'JSON array']
  context text [note: 'JSON object, tùy chọn']
}

Table analyses {
  analysis_id integer [pk, increment]
  incident_id integer [not null, unique, ref: - incidents.incident_id]
  attack_type text [not null, note: 'port_scan | ssh_bruteforce | web_attack | dos | benign']
  severity text [not null, note: 'low | medium | high']
  attack_technique text [note: 'NULL khi benign']
  mitigation_ids text [note: 'JSON array mã M10xx']
  mitigation text
  explanation text
  model text
  processing_ms integer [note: '>= 0']
  status text [not null, default: 'pending', note: 'pending | confirmed | rejected']
  created_at text [not null]
  reviewed_at text
}

Table alerts {
  alert_id integer [pk, increment]
  incident_id integer [not null, ref: > incidents.incident_id]
  ts text [not null, note: 'ISO 8601, giờ Việt Nam']
  src_ip text [not null]
  src_port integer
  dest_ip text [not null]
  dest_port integer
  proto text
  signature_id integer
  signature text
  category text
  severity integer [note: '1 = nghiêm trọng nhất']
}
```

## Ràng buộc chính

| Ràng buộc | Bảng | Mục đích |
|---|---|---|
| `PRIMARY KEY (incident_id)` | incidents | Mỗi sự cố một ID |
| `CHECK (end_time >= start_time)`, `CHECK (alert_count >= 0)` | incidents | Chặn dữ liệu pipeline sai |
| `FOREIGN KEY incident_id → incidents ON DELETE CASCADE` | analyses | Không có kết quả "mồ côi" |
| `UNIQUE (incident_id)` | analyses | Nạp lại không nhân đôi; một kết quả hiện hành / sự cố |
| `CHECK attack_type IN (...)`, `CHECK severity IN (...)`, `CHECK status IN (...)` | analyses | Đúng bộ giá trị cả nhóm đã chốt |
| Chỉ mục `status`, `severity` | analyses | Lọc nhanh trên dashboard |
| `FOREIGN KEY incident_id → incidents ON DELETE CASCADE` | alerts | Xóa sự cố thì xóa luôn cảnh báo gốc |
| `UNIQUE (incident_id, ts, signature_id, src_port, dest_port)` | alerts | Nạp lại cùng eve.json không nhân đôi |
