"""Công cụ tra cứu MITRE ATT&CK theo mã kỹ thuật, dùng cho agent.

Đọc agent/techniques.json (tạo bằng build_techniques.py), không đọc file STIX lớn.

Thử nhanh:
    python agent/attack_lookup.py T1110.001
"""
import json
import sys
from pathlib import Path

DATA_PATH = Path(__file__).resolve().parent / "techniques.json"
_DATA = json.loads(DATA_PATH.read_text(encoding="utf-8"))


def allowed_codes(attack_type):
    """Danh sách mã agent được chọn cho một attack_type (rỗng với benign)."""
    return _DATA["codes_by_type"].get(attack_type, [])


def lookup(code):
    """Tra một mã kỹ thuật. Trả về dict thông tin, hoặc {'error': ...} nếu mã không có trong danh sách."""
    tech = _DATA["techniques"].get(code)
    if tech is None:
        return {"error": f"Mã {code} không nằm trong danh sách kỹ thuật của đề tài",
                "allowed": sorted(_DATA["techniques"])}
    return tech


if __name__ == "__main__":
    code = sys.argv[1] if len(sys.argv) > 1 else "T1046"
    print(json.dumps(lookup(code), ensure_ascii=False, indent=2))
