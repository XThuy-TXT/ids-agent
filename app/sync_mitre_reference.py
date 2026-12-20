"""Dong bo data/mitre/mitre_reference.json theo agent/techniques.json (TV2).

Bang tham chieu dung de kiem tra ket qua agent (load_analyses.py) va hien
ten / lien ket tren dashboard. Ky thuat nao agent duoc phep chon ma bang nay
thieu thi ket qua bi loai khi nap, nen chay lai script moi khi TV2 cap nhat
techniques.json. Giu nguyen mo ta tieng Viet ("vi") da viet tay cho bien phap.

Vi du:
    python app/sync_mitre_reference.py
    python app/sync_mitre_reference.py --techniques duong/dan/techniques.json
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_TECHNIQUES = BASE_DIR / "agent" / "techniques.json"
REFERENCE_PATH = BASE_DIR / "data" / "mitre" / "mitre_reference.json"


def tactic_title(slug: str) -> str:
    # "credential-access" -> "Credential Access"
    return " ".join(w.capitalize() for w in slug.split("-"))


def sync(techniques_path: Path, reference_path: Path) -> tuple[int, int, int, int]:
    src = json.loads(techniques_path.read_text(encoding="utf-8"))
    ref = json.loads(reference_path.read_text(encoding="utf-8"))
    old_tech = ref.get("techniques", {})
    old_mit = ref.get("mitigations", {})

    techniques, mitigations = {}, dict(old_mit)
    for code, t in sorted(src["techniques"].items()):
        mit_ids = []
        for m in t.get("mitigations", []):
            mid = m["id"] if isinstance(m, dict) else m
            mit_ids.append(mid)
            if mid not in mitigations:
                mitigations[mid] = {"name": m.get("name", mid) if isinstance(m, dict) else mid, "vi": ""}
        techniques[code] = {
            "name": t["name"],
            "tactic": ", ".join(tactic_title(x) for x in t.get("tactics", [])),
            "mitigations": mit_ids,
        }

    ref["techniques"] = techniques
    ref["mitigations"] = dict(sorted(mitigations.items()))
    ref["_note"] = (
        "Bang tra cuu MITRE ATT&CK rut gon, sinh bang app/sync_mitre_reference.py tu "
        f"agent/techniques.json (ATT&CK {src.get('attack_version', '?')}). "
        "Truong 'vi' cua bien phap viet tay, script giu nguyen khi chay lai."
    )
    reference_path.write_text(json.dumps(ref, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    added_t = len(set(techniques) - set(old_tech))
    removed_t = len(set(old_tech) - set(techniques))
    added_m = len(set(mitigations) - set(old_mit))
    return len(techniques), added_t, removed_t, added_m


def main() -> None:
    ap = argparse.ArgumentParser(description="Dong bo mitre_reference.json theo techniques.json")
    ap.add_argument("--techniques", type=Path, default=DEFAULT_TECHNIQUES)
    ap.add_argument("--reference", type=Path, default=REFERENCE_PATH)
    args = ap.parse_args()
    n, at, rt, am = sync(args.techniques, args.reference)
    print(f"{n} ky thuat (them {at}, bo {rt}); them {am} bien phap moi")


if __name__ == "__main__":
    main()
