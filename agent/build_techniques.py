"""Trích các kỹ thuật ATT&CK dùng trong đề tài ra file nhỏ agent/techniques.json.

Chỉ cần chạy một lần (hoặc khi đổi danh sách mã / cập nhật dữ liệu ATT&CK):
    python agent/build_techniques.py

Đầu vào: data/attack/enterprise-attack.json (tải từ mitre-attack/attack-stix-data, không commit)
Đầu ra:  agent/techniques.json (nhỏ, có commit để cả nhóm dùng)
"""
import json
import re
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
STIX_PATH = BASE_DIR / "data" / "attack" / "enterprise-attack.json"
OUT_PATH = BASE_DIR / "agent" / "techniques.json"

# Mã kỹ thuật agent được phép chọn, nhóm theo attack_type đã chốt trong docs/schema.md.
CODES_BY_TYPE = {
    "port_scan": ["T1046", "T1595", "T1595.001", "T1595.002"],
    "ssh_bruteforce": ["T1110", "T1110.001", "T1110.003", "T1110.004", "T1021.004", "T1078"],
    "web_attack": ["T1190", "T1059", "T1059.004", "T1505.003"],
    "dos": ["T1498", "T1498.001", "T1499", "T1499.001", "T1499.002"],
    "benign": [],
}

MAX_DESC = 700      # cắt mô tả cho gọn, đỡ tốn token khi gửi LLM
MAX_HOW = 300


def clean(text, limit):
    """Bỏ phần (Citation: ...) và link markdown, cắt độ dài."""
    text = re.sub(r"\(Citation:[^)]*\)", "", text or "")
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    text = re.sub(r"<[^>]+>", "", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= limit else text[:limit].rsplit(" ", 1)[0] + "..."


def mitre_ref(obj):
    """Trả về (mã, url) trong external_references có source_name là mitre-attack."""
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id"), ref.get("url")
    return None, None


def active(obj):
    return not obj.get("revoked") and not obj.get("x_mitre_deprecated")


def main():
    objects = json.loads(STIX_PATH.read_text(encoding="utf-8"))["objects"]

    # Bước 1: bảng tra mã -> kỹ thuật, và id dài -> biện pháp
    techniques = {}
    for o in objects:
        if o["type"] == "attack-pattern" and active(o):
            code, _ = mitre_ref(o)
            techniques[code] = o
    mitigations = {o["id"]: o for o in objects if o["type"] == "course-of-action" and active(o)}

    # Bước 2: gom các dây "mitigates" theo kỹ thuật được nhắm tới
    mitigates = {}
    for o in objects:
        if (o["type"] == "relationship" and o["relationship_type"] == "mitigates"
                and active(o) and o["source_ref"] in mitigations):
            mitigates.setdefault(o["target_ref"], []).append(o)

    # Bước 3: với mỗi mã cần dùng, lấy thông tin kỹ thuật và các biện pháp
    out = {}
    for codes in CODES_BY_TYPE.values():
        for code in codes:
            tech = techniques.get(code)
            if tech is None:
                raise SystemExit(f"Không tìm thấy {code} trong {STIX_PATH} (có thể đã bị thu hồi)")
            _, url = mitre_ref(tech)
            mits = []
            for rel in mitigates.get(tech["id"], []):
                m = mitigations[rel["source_ref"]]
                m_code, m_url = mitre_ref(m)
                mits.append({"id": m_code, "name": m["name"],
                             "how": clean(rel.get("description", ""), MAX_HOW), "url": m_url})
            out[code] = {
                "id": code,
                "name": tech["name"],
                "tactics": [p["phase_name"] for p in tech.get("kill_chain_phases", [])],
                "description": clean(tech.get("description", ""), MAX_DESC),
                "url": url,
                "mitigations": sorted(mits, key=lambda m: m["id"]),
            }

    version = next((o.get("x_mitre_version") for o in objects if o["type"] == "x-mitre-collection"), None)
    data = {"attack_version": version, "codes_by_type": CODES_BY_TYPE, "techniques": out}
    OUT_PATH.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Đã ghi {len(out)} kỹ thuật (ATT&CK {version}) vào {OUT_PATH}")


if __name__ == "__main__":
    main()
