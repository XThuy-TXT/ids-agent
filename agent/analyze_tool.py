"""Agent có tra cứu MITRE ATT&CK bằng tool calling (cấu hình "agent có tra cứu").

Quy trình cho mỗi sự cố:
    đọc sự cố -> kết luận loại -> chọn mã trong danh sách của loại đó
    -> gọi công cụ lookup_attack(mã) -> chọn biện pháp từ kết quả tra -> trả JSON

Cách chạy (từ thư mục gốc ids-agent/, venv đang bật):
    python agent/analyze_tool.py data/sample/incidents_fake.json 5

Cấu hình "agent không tra cứu" vẫn là analyze_one.py, giữ nguyên để so sánh.
"""
import json
import os
import re
import sys
import time

from dotenv import load_dotenv
from groq import Groq

import attack_lookup
from analyze_one import ATTACK_TYPES, MODEL, add_severity, load_incident

MAX_TOOL_ROUNDS = 3  # tối đa 3 lượt gọi công cụ cho một sự cố, đỡ tốn hạn mức

REQUIRED_FIELDS = [
    "incident_id", "attack_type", "attack_technique",
    "mitigation_ids", "explanation", "mitigation",
]

TOOLS = [{
    "type": "function",
    "function": {
        "name": "lookup_attack",
        "description": ("Tra một kỹ thuật MITRE ATT&CK theo mã. Trả về tên, tactic, mô tả chính thức "
                        "và danh sách biện pháp giảm thiểu (mã M10xx, tên, cách làm)."),
        "parameters": {
            "type": "object",
            "properties": {
                "code": {"type": "string", "description": "Mã kỹ thuật, ví dụ T1110.001",
                         "enum": sorted(attack_lookup._DATA["techniques"])},
            },
            "required": ["code"],
        },
    },
}]


def _codes_text():
    """Danh sách mã được chọn cho từng loại, kèm tên, để đưa vào prompt."""
    lines = []
    for attack_type in ATTACK_TYPES:
        codes = attack_lookup.allowed_codes(attack_type)
        if not codes:
            lines.append(f"- {attack_type}: không có mã (attack_technique = null)")
            continue
        names = ", ".join(f"{c} ({attack_lookup.lookup(c)['name']})" for c in codes)
        lines.append(f"- {attack_type}: {names}")
    return "\n".join(lines)


SYSTEM_PROMPT = f"""Bạn là chuyên viên phân tích an ninh mạng. Bạn nhận một sự cố ở dạng JSON, \
gồm các cảnh báo của Suricata đã được gom lại.

Làm theo đúng thứ tự:
1. Đọc dấu hiệu trong sự cố (tên luật, cổng, số cảnh báo, thời gian) và kết luận attack_type, \
một trong {json.dumps(ATTACK_TYPES)}. "benign" nghĩa là lưu lượng bình thường, không phải tấn công.
2. Nếu không phải benign: chọn MỘT mã kỹ thuật trong danh sách của đúng loại đó. Chọn mã cụ thể nhất \
mà dấu hiệu cho phép; nếu không phân biệt được các mã con thì chọn mã cha.
{_codes_text()}
Lưu ý khi chọn mã port_scan: T1046 (Network Service Discovery) là dò quét dịch vụ của các máy \
trong cùng mạng nội bộ; T1595 và mã con (Active Scanning) là trinh sát hạ tầng của nạn nhân từ \
Internet bên ngoài. Các sự cố ở đây đến từ mạng nội bộ (địa chỉ IP riêng như 192.168.x.x, 10.x.x.x), \
nên quét cổng giữa các máy này là T1046. Chỉ chọn T1595 khi IP nguồn là địa chỉ công cộng bên ngoài.
Lưu ý khi chọn mã dos: SYN flood, ACK flood (làm cạn bảng trạng thái kết nối TCP của máy đích) là \
T1499.001; làm ngập băng thông bằng lưu lượng lớn là T1498.001; làm cạn tài nguyên của dịch vụ web \
(ví dụ HTTP flood) là T1499.002.
3. Gọi công cụ lookup_attack với mã đã chọn. Đọc mô tả để xác nhận mã khớp với dấu hiệu; \
nếu không khớp, có thể tra một mã khác trong cùng danh sách.
4. Chọn trong các biện pháp mà công cụ trả về 2–3 biện pháp phù hợp nhất với dấu hiệu của sự cố \
(không chép hết danh sách). Chỉ dùng biện pháp có trong kết quả tra, không tự nghĩ thêm mã M nào.
5. Nếu là benign: không gọi công cụ, attack_technique = null, mitigation_ids = [].

Câu trả lời cuối chỉ gồm MỘT đối tượng JSON, không viết gì ngoài JSON, với đúng các trường:
- incident_id: số nguyên, giữ nguyên như đầu vào
- attack_type: như bước 1
- attack_technique: mã đã tra ở bước 3, hoặc null nếu benign
- mitigation_ids: danh sách mã M10xx đã chọn ở bước 4
- explanation: giải thích ngắn bằng tiếng Việt, dựa trên dấu hiệu và mô tả kỹ thuật đã tra
- mitigation: cách xử lý bằng tiếng Việt, mỗi ý ghi kèm mã M tương ứng trong ngoặc
"""


def _parse_json(text):
    """Lấy đối tượng JSON từ câu trả lời (bỏ ```json ... ``` nếu model lỡ thêm)."""
    text = (text or "").strip()
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", text, re.S)
        if match:
            return json.loads(match.group(0))
        raise


def _create(client, messages, **extra):
    return client.chat.completions.create(
        model=MODEL, messages=messages, temperature=0,
        reasoning_effort="low", max_completion_tokens=2000, **extra,
    )


def call_agent(incident):
    """Chạy vòng lặp tool calling cho một sự cố.

    Trả về (chuỗi trả lời cuối, vết) với vết = {"lookups": [...], "llm_calls": n}.
    """
    load_dotenv()
    client = Groq(api_key=os.getenv("GROQ_API_KEY"))
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": json.dumps(incident, ensure_ascii=False)},
    ]
    trace = {"lookups": [], "llm_calls": 0}

    for _ in range(MAX_TOOL_ROUNDS + 1):
        allow_tools = len(trace["lookups"]) < MAX_TOOL_ROUNDS
        extra = {"tools": TOOLS, "tool_choice": "auto"} if allow_tools else {}
        msg = _create(client, messages, **extra).choices[0].message
        trace["llm_calls"] += 1
        if not getattr(msg, "tool_calls", None):
            return msg.content or "", trace

        # Model xin gọi công cụ: chạy rồi gửi kết quả lại
        messages.append({
            "role": "assistant", "content": msg.content or "",
            "tool_calls": [{"id": tc.id, "type": "function",
                            "function": {"name": tc.function.name, "arguments": tc.function.arguments}}
                           for tc in msg.tool_calls],
        })
        for tc in msg.tool_calls:
            try:
                code = json.loads(tc.function.arguments or "{}").get("code", "")
            except json.JSONDecodeError:
                code = ""
            result = attack_lookup.lookup(code)
            if "error" not in result:
                trace["lookups"].append(code)
            messages.append({"role": "tool", "tool_call_id": tc.id,
                             "content": json.dumps(result, ensure_ascii=False)})

    return "", trace  # hết lượt mà chưa có câu trả lời cuối


def validate(result, incident_id, lookups):
    """Kiểm tra tầng nội dung. Trả về danh sách lỗi (rỗng nghĩa là hợp lệ)."""
    errors = [f"Thiếu trường: {f}" for f in REQUIRED_FIELDS if f not in result]
    if errors:
        return errors

    got_id = result["incident_id"]
    if not isinstance(got_id, int) or isinstance(got_id, bool) or got_id != incident_id:
        errors.append(f"incident_id sai: nhận {got_id!r}, cần {incident_id}")
    attack_type = result["attack_type"]
    if attack_type not in ATTACK_TYPES:
        errors.append(f"attack_type không hợp lệ: {attack_type!r}")
    for field in ("explanation", "mitigation"):
        if not isinstance(result[field], str) or not result[field].strip():
            errors.append(f"{field} rỗng hoặc không phải chữ")

    technique, mit_ids = result["attack_technique"], result["mitigation_ids"]
    if not isinstance(mit_ids, list):
        return errors + ["mitigation_ids phải là danh sách"]

    if attack_type == "benign":
        if technique is not None or mit_ids:
            errors.append("benign thì attack_technique phải là null và mitigation_ids rỗng")
        return errors
    if attack_type not in ATTACK_TYPES:
        return errors

    allowed = attack_lookup.allowed_codes(attack_type)
    if technique not in allowed:
        errors.append(f"Mã {technique!r} không thuộc danh sách của {attack_type}: {allowed}")
    elif technique not in lookups:
        errors.append(f"Mã {technique} chưa được tra bằng công cụ (đã tra: {lookups})")
    else:
        valid_mits = {m["id"] for m in attack_lookup.lookup(technique)["mitigations"]}
        if not mit_ids:
            errors.append("mitigation_ids rỗng dù không phải benign")
        bad = [m for m in mit_ids if m not in valid_mits]
        if bad:
            errors.append(f"Biện pháp không có trong kết quả tra của {technique}: {bad}")
    return errors


def analyze(incident):
    """Phân tích một sự cố. Trả về (kết quả, lỗi, vết); kết quả có thêm processing_ms."""
    start = time.perf_counter()
    raw, trace = call_agent(incident)
    elapsed = round((time.perf_counter() - start) * 1000)
    trace["raw"] = raw
    try:
        result = _parse_json(raw)
    except json.JSONDecodeError as e:
        return None, f"JSON sai cú pháp: {e}", trace
    if not isinstance(result, dict):
        return None, "JSON không phải một đối tượng", trace
    errors = validate(result, incident["incident_id"], trace["lookups"])
    if errors:
        return None, "; ".join(errors), trace
    add_severity(result)
    result["model"] = MODEL + "+lookup"
    result["processing_ms"] = elapsed
    return result, None, trace


def main():
    if len(sys.argv) != 3:
        raise SystemExit("Cách dùng: python agent/analyze_tool.py <file_su_co.json> <incident_id>")
    path, incident_id = sys.argv[1], int(sys.argv[2])
    incident = load_incident(path, incident_id)
    result, error, trace = analyze(incident)
    print(f"Đã tra: {trace['lookups'] or 'không tra'} | số lần gọi LLM: {trace['llm_calls']}")
    if error:
        print(f"LỖI (sự cố {incident_id}): {error}")
        print("Model trả về:", trace["raw"])
        sys.exit(1)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
