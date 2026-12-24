"""Phân tích một sự cố bằng LLM và kiểm tra kết quả trả về.

Cách chạy (từ thư mục gốc ids-agent/):
    python agent/analyze_one.py data/sample/incidents_fake.json 4
"""
import json
import re
import sys

import llm_provider

MODEL = llm_provider.MODEL_LABEL  # vd "cloudflare/openai/gpt-oss-20b" hoặc "deepseek/deepseek-flash", ghi vào trường model

# Chỉnh danh sách nhãn ở đây khi nhóm chốt.
ATTACK_TYPES = ["port_scan", "ssh_bruteforce", "web_attack", "dos", "benign"]
SEVERITIES = ["low", "medium", "high"]
REQUIRED_FIELDS = [
    "incident_id", "attack_type",
    "attack_technique", "explanation", "mitigation",
]

# Mức độ suy ra từ loại tấn công, theo giai đoạn tấn công trong ATT&CK:
# trinh sát -> low, cố xâm nhập -> medium, gây gián đoạn dịch vụ -> high.
# LLM không chọn severity; code điền sau khi kết quả đã qua validate.
SEVERITY_BY_TYPE = {
    "port_scan": "low",        # Reconnaissance / Discovery
    "ssh_bruteforce": "medium",  # Credential Access
    "web_attack": "medium",    # Initial Access
    "dos": "high",             # Impact
    "benign": "low",
}


def add_severity(result):
    """Điền severity theo attack_type. Gọi sau khi validate đã qua."""
    result["severity"] = SEVERITY_BY_TYPE[result["attack_type"]]
    return result

# Dùng chung cho cả hai cấu hình agent (analyze_tool.py import lại), để so sánh công bằng.
NOISE_HINT = """Lưu ý về nhiễu: sự cố chỉ gồm cảnh báo bất thường giao thức của chính Suricata \
(tên luật bắt đầu bằng "SURICATA", ví dụ ICMPv4 unknown code, HTTP compression bomb, \
excessive header repetition) hoặc chỉ gồm ping ICMP, không kèm dấu hiệu tấn công nào khác, \
thì nghiêng về benign. Chú ý chiều kết nối: nếu dest_ports chỉ gồm cổng ngẫu nhiên cao \
(lớn hơn 1024, không phải cổng dịch vụ quen thuộc như 22, 80, 443, 8080, 3306) thì cảnh báo \
thường nằm trên gói phản hồi của máy chủ, không phải lưu lượng tấn công."""

SYSTEM_PROMPT = f"""Bạn là chuyên viên an ninh mạng. Bạn nhận một sự cố ở dạng JSON, \
gồm các cảnh báo của Suricata đã được gom lại.
Hãy phân tích và chỉ trả lời bằng MỘT đối tượng JSON, không viết gì ngoài JSON, \
gồm đúng các trường sau:
- incident_id: số nguyên, giữ nguyên như đầu vào
- attack_type: một trong {json.dumps(ATTACK_TYPES)}
- attack_technique: mã kỹ thuật MITRE ATT&CK, ví dụ "T1046"; null nếu attack_type là benign
- explanation: giải thích ngắn bằng tiếng Việt vì sao bạn kết luận như vậy
- mitigation: cách xử lý bằng tiếng Việt; chuỗi rỗng nếu attack_type là benign
{NOISE_HINT}
"""


def load_incident(path, incident_id):
    """Đọc file danh sách sự cố, trả về sự cố có incident_id cần tìm."""
    with open(path, encoding="utf-8") as f:
        incidents = json.load(f)
    for incident in incidents:
        if incident["incident_id"] == incident_id:
            return incident
    raise SystemExit(f"Không tìm thấy sự cố {incident_id} trong {path}")


def call_llm(incident):
    """Gửi sự cố cho LLM (nhà cung cấp chọn trong .env), trả về chuỗi chữ model trả lời."""
    msg = llm_provider.chat([
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": json.dumps(incident, ensure_ascii=False)},
    ], json_mode=True)
    return msg.content or ""


def validate(result, incident_id):
    """Kiểm tra tầng nội dung. Trả về danh sách lỗi (rỗng nghĩa là hợp lệ)."""
    errors = []

    # 1. Có đủ trường không
    for field in REQUIRED_FIELDS:
        if field not in result:
            errors.append(f"Thiếu trường: {field}")
    if errors:
        return errors

    # 2. Từng trường có đúng kiểu và đúng giá trị không
    got_id = result["incident_id"]
    if not isinstance(got_id, int) or isinstance(got_id, bool) or got_id != incident_id:
        errors.append(f"incident_id sai: nhận {got_id!r}, cần {incident_id}")
    if result["attack_type"] not in ATTACK_TYPES:
        errors.append(f"attack_type không hợp lệ: {result['attack_type']!r}")
    benign = result["attack_type"] == "benign"
    technique = result["attack_technique"]
    if benign:
        if technique is not None:
            errors.append(f"benign thì attack_technique phải là null, nhận {technique!r}")
    elif not isinstance(technique, str) or not re.fullmatch(r"T\d{4}(\.\d{3})?", technique):
        errors.append(f"attack_technique không đúng dạng Txxxx: {technique!r}")
    errors += check_text_fields(result, benign)
    return errors


def check_text_fields(result, benign):
    """explanation luôn phải có chữ; mitigation được rỗng khi benign (không có gì để xử lý)."""
    errors = []
    if not isinstance(result["explanation"], str) or not result["explanation"].strip():
        errors.append("explanation rỗng hoặc không phải chữ")
    mitigation = result["mitigation"]
    if not isinstance(mitigation, str) or (not benign and not mitigation.strip()):
        errors.append("mitigation rỗng hoặc không phải chữ")
    return errors


def main():
    if len(sys.argv) != 3:
        raise SystemExit("Cách dùng: python agent/analyze_one.py <file_su_co.json> <incident_id>")
    path, incident_id = sys.argv[1], int(sys.argv[2])

    incident = load_incident(path, incident_id)
    raw = call_llm(incident)

    # Tầng cú pháp: có đọc được thành JSON không
    try:
        result = json.loads(raw)
    except json.JSONDecodeError as e:
        print(f"LỖI cú pháp JSON: {e}")
        print("Model trả về:", raw)
        sys.exit(1)

    # Tầng nội dung
    errors = validate(result, incident_id)
    if errors:
        print(f"LỖI nội dung (sự cố {incident_id}):")
        for err in errors:
            print(" -", err)
        print("Model trả về:", raw)
        sys.exit(1)

    add_severity(result)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
