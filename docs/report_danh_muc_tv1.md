# Danh mục (phần nội dung TV1) — chờ ghép với TV2/TV3

*Đây là danh mục hình/bảng/từ viết tắt/tài liệu tham khảo chỉ tính trong phạm vi các mục TV1 viết (1.1, 1.5, 2.3, 3.1, 3.2, phần Suricata của 3.5.3). Số thứ tự và trang sẽ đánh lại khi ghép bản báo cáo đầy đủ cùng TV2/TV3.*

## Danh mục bảng biểu (phần TV1)

| Vị trí | Tên bảng |
|---|---|
| 1.5 | Công cụ và công nghệ sử dụng |
| 3.1 | Tổng hợp kết quả kiểm thử 12 kịch bản tấn công (nguồn: `lab/attack_log.md`) |
| 3.2 | So sánh 3 ngưỡng gap gộp sự cố (2 / 5 / 10 phút) |
| 3.5.3 | So sánh agent không tra cứu / có tra cứu so với chỉ dùng Suricata (nguồn: `docs/notes_llm.md`, Lần 4) |

## Danh mục hình vẽ (phần TV1)

| Vị trí | Tên hình | File |
|---|---|---|
| 3.1 | Sơ đồ kiến trúc lab thực nghiệm (Kali – Ubuntu/Suricata – mạng Host-only) | `lab_architecture.png` (đã chèn vào Word) |
| 2.3 | Sơ đồ luồng xử lý pipeline (đọc log → gom sự cố → nạp CSDL → agent → dashboard) | `pipeline_flow.png` (đã chèn vào Word) |

## Từ viết tắt liên quan tới phần TV1

| Viết tắt | Nghĩa đầy đủ |
|---|---|
| IDS | Intrusion Detection System — Hệ thống phát hiện xâm nhập |
| IPS | Intrusion Prevention System — Hệ thống ngăn chặn xâm nhập |
| EVE (JSON) | Extensible Event Format — định dạng log sự kiện của Suricata |
| SID | Signature ID — mã định danh luật Suricata |
| DVWA | Damn Vulnerable Web Application — ứng dụng web có lỗ hổng dùng để kiểm thử |
| SQLi | SQL Injection |
| DoS | Denial of Service — Từ chối dịch vụ |
| SSH | Secure Shell |
| ATT&CK | Adversarial Tactics, Techniques, and Common Knowledge (khung tri thức MITRE) |
| STIX | Structured Threat Information Expression — định dạng dữ liệu tri thức tấn công |
| CSDL | Cơ sở dữ liệu |
| LLM | Large Language Model — Mô hình ngôn ngữ lớn |
| API | Application Programming Interface |

## Tài liệu tham khảo bổ sung (phần TV1, ngoài danh sách đã có trong đề cương)

- Open Information Security Foundation (OISF). *Suricata Rules Documentation* — cấu trúc luật, threshold, EVE JSON. https://docs.suricata.io/en/latest/rules/
- Proofpoint Emerging Threats. *ET Open Ruleset*. https://rules.emergingthreats.net/
- DVWA Project. *Damn Vulnerable Web Application*. https://github.com/digininja/DVWA
