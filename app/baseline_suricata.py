"""Cau hinh "chi Suricata": suy ra ket qua chi tu ten luat, khong dung LLM.

Ke hoach tuan 3 (TV3). Xuat dung dinh dang ket qua cua agent (docs/schema.md)
de evaluate.py cham cong bang voi agent.

Vi du:
    python app/baseline_suricata.py data/sample/incidents_fake.json -o data/results/baseline_fake.json
    python app/baseline_suricata.py data/sample/incidents_lab.json  -o data/results/baseline.json
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from pathlib import Path
from typing import List, Optional, Tuple

BASE_DIR = Path(__file__).resolve().parent.parent

# Quy tac theo thu tu uu tien: luat cu the hon dung truoc.
# Moi quy tac: (attack_type, cac tu khoa, can them dieu kien gi)
RULES: List[Tuple[str, Tuple[str, ...], Tuple[str, ...]]] = [
    # (loai, tu khoa trong ten luat/category, phai co them it nhat 1 tu nay; rong = khong can)
    ("ssh_bruteforce", ("BRUTE", "LIBSSH", "PASSWORD GUESS", "LOGIN ATTEMPT"), ("SSH",)),
    ("web_attack", ("WEB_SERVER", "WEB_SPECIFIC", "WEB_ATTACK", "SQL INJECTION", "SQLI",
                    "XSS", "WEB APPLICATION ATTACK", "SQLMAP"), ()),
    ("dos", ("DOS", "DDOS", "FLOOD", "DENIAL OF SERVICE"), ()),
    ("port_scan", ("SCAN", "NMAP", "PORTSCAN", "INFORMATION LEAK"), ()),
]

DEFAULTS = {
    # attack_type: (severity, technique, mitigation_ids, mitigation)
    "port_scan": ("medium", "T1046", ["M1031", "M1030", "M1042"],
                  "Đóng cổng/dịch vụ không cần thiết, bật IPS chặn IP quét, phân vùng mạng."),
    "ssh_bruteforce": ("high", "T1110", ["M1036", "M1032", "M1027"],
                       "Khóa IP sau nhiều lần đăng nhập sai (fail2ban), dùng khóa SSH, mật khẩu mạnh."),
    "web_attack": ("high", "T1190", ["M1050", "M1051", "M1016"],
                   "Bật WAF chặn payload, vá ứng dụng web, quét lỗ hổng định kỳ."),
    # T1498 chi la ma mac dinh cho DoS mang chung (vd NTP DDoS); luat SYN flood duoc doi
    # sang T1499.001 trong analyze() ben duoi, khop dap an nhom chot 21/12.
    "dos": ("high", "T1498", ["M1037"],
            "Lọc lưu lượng ở biên: chặn IP nguồn, giới hạn tốc độ."),
    "benign": ("low", None, [], "Không cần xử lý."),
}


def classify_signature(text: str) -> Optional[Tuple[str, str]]:
    """Tra ve (attack_type, tu khoa khop) hoac None."""
    up = text.upper()
    for attack_type, keywords, also in RULES:
        for kw in keywords:
            if kw in up and (not also or any(a in up for a in also)):
                return attack_type, kw
    return None


def classify_incident(inc: dict) -> Tuple[str, str]:
    """Bo phieu theo so canh bao cua tung luat. Khong luat nao khop => benign."""
    ctx = inc.get("context") or {}
    sigs = inc.get("signatures", [])
    counts = ctx.get("signature_counts") or (
        {sigs[0]: inc.get("alert_count", 1)} if len(sigs) == 1 else {s: 1 for s in sigs})
    # category cua Suricata (neu pipeline co) giup khi ten luat khong ro
    cats = " ".join(ctx.get("categories") or [])

    votes: Counter = Counter()
    why = {}
    for sig, n in counts.items():
        hit = classify_signature(sig) or (classify_signature(cats) if cats else None)
        if hit:
            votes[hit[0]] += n
            why.setdefault(hit[0], (sig, hit[1], 0))
            why[hit[0]] = (why[hit[0]][0], why[hit[0]][1], why[hit[0]][2] + n)
    if not votes:
        return "benign", "Không luật nào khớp quy tắc tấn công (vd chỉ có cảnh báo POLICY/INFO) nên xếp benign."
    attack_type, _ = votes.most_common(1)[0]
    sig, kw, n = why[attack_type]
    return attack_type, f"Luật Suricata \"{sig}\" ({n} cảnh báo) chứa từ khóa \"{kw}\" → {attack_type}."


def analyze(inc: dict) -> dict:
    t0 = time.perf_counter()
    attack_type, explanation = classify_incident(inc)
    severity, technique, mit_ids, mitigation = DEFAULTS[attack_type]
    # SYN flood lam can bang ket noi TCP cua may dich: T1499.001 OS Exhaustion Flood (nhom chot 21/12)
    if attack_type == "dos" and any("SYN" in s.upper() for s in inc.get("signatures", [])):
        technique = "T1499.001"
    ms = int(round((time.perf_counter() - t0) * 1000))
    return {
        "incident_id": inc["incident_id"],
        "attack_type": attack_type,
        "severity": severity,
        "attack_technique": technique,
        "mitigation_ids": list(mit_ids),
        "mitigation": mitigation,
        "explanation": explanation,
        "model": "baseline-suricata",
        "processing_ms": ms,
        "status": "pending",
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Baseline chi dung ten luat Suricata")
    ap.add_argument("incidents", type=Path, nargs="?",
                    default=BASE_DIR / "data" / "sample" / "incidents_fake.json")
    ap.add_argument("-o", "--out", type=Path, default=BASE_DIR / "data" / "results" / "baseline_suricata.json")
    args = ap.parse_args(argv)

    incidents = json.loads(args.incidents.read_text(encoding="utf-8"))
    results = [analyze(inc) for inc in incidents]

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Baseline: {len(results)} su co -> {args.out}")
    for r in results:
        print(f"  #{r['incident_id']:<3} {r['attack_type']:<15} {r['attack_technique'] or '-':<7} {r['explanation']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
