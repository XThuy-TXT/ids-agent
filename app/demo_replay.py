"""Demo phat lai: nap san su co + ket qua agent vao CSDL, khong can lab, mang hay han muc LLM.

Ke hoach nuoc rut (TV3): ban du phong khi demo truc tiep (pipeline/run_demo.py) loi,
mat mang hoac het han muc Cloudflare. Dung du lieu that cua lab:
  - su co:          data/sample/incidents_lab.json
  - canh bao goc:   data/sample/eve_sample.json
  - ket qua agent:  data/results/cf_lab_lookup.json (Lan 4, co tra cuu ATT&CK)

Che do "nho giot" (--hold): giu lai vai su co, roi dua vao CSDL tung su co mot sau moi
--every giay, nhu the pipeline vua phat hien. Dashboard (tu lam moi 15 giay) se hien nhan
"Moi", thong bao, va to do su co muc cao -- trinh dien duoc ca vong tu dong ma khong goi LLM.

Cach chay (tu thu muc goc ids-agent/):
    python app/demo_replay.py                      # nap tat ca 30 su co, xong ngay
    python app/demo_replay.py --hold 26,28,30      # nap 27 su co, roi dua 26 -> 28 -> 30 vao moi 20 giay
    python app/demo_replay.py --hold 26,28,30 --every 30
Mo dashboard o cua so khac: python -m streamlit run app/dashboard.py
Kich ban bam: docs/demo_script.md
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR / "app"))
sys.path.insert(0, str(BASE_DIR / "pipeline"))

from db import DB_PATH, get_connection, init_db  # noqa: E402
import load_alerts  # noqa: E402
import load_analyses  # noqa: E402
import load_incidents  # noqa: E402

INCIDENTS = BASE_DIR / "data" / "sample" / "incidents_lab.json"
EVE = BASE_DIR / "data" / "sample" / "eve_sample.json"
ANALYSES = BASE_DIR / "data" / "results" / "cf_lab_lookup.json"


def _load_subset(conn, incidents: list, analyses: list, tmp: Path) -> tuple[int, int]:
    """Nap mot nhom su co + ket qua cua chung bang chinh cac ham nap cua nhom."""
    inc_path, an_path = tmp / "incidents.json", tmp / "analyses.json"
    inc_path.write_text(json.dumps(incidents, ensure_ascii=False), encoding="utf-8")
    an_path.write_text(json.dumps(analyses, ensure_ascii=False), encoding="utf-8")
    load_incidents.load_incidents(conn, inc_path)
    load_alerts.load_alerts(conn, EVE)  # INSERT OR IGNORE: chi them canh bao cua su co moi
    ok, rejected = load_analyses.load_analyses(conn, an_path)
    return ok, rejected


def main() -> int:
    ap = argparse.ArgumentParser(description="Demo phat lai tren du lieu lab da phan tich san")
    ap.add_argument("--hold", default="",
                    help="incident_id giu lai de dua vao dan, theo thu tu (vd 26,28,30)")
    ap.add_argument("--every", type=int, default=20, help="so giay giua hai su co nho giot (mac dinh 20)")
    ap.add_argument("--analyses", type=Path, default=ANALYSES, help="file ket qua agent dung cho demo")
    args = ap.parse_args()

    hold = [int(x) for x in args.hold.split(",") if x.strip()]
    incidents = json.loads(INCIDENTS.read_text(encoding="utf-8"))
    analyses = json.loads(args.analyses.read_text(encoding="utf-8"))
    by_id_inc = {int(i["incident_id"]): i for i in incidents}
    by_id_an = {int(a["incident_id"]): a for a in analyses}
    unknown = [i for i in hold if i not in by_id_inc]
    if unknown:
        ap.error(f"Khong co su co {unknown} trong {INCIDENTS.name}")

    conn = get_connection()
    try:
        init_db(conn, reset=True)  # CSDL sach: moi lan demo bat dau giong nhau
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            first = [i for i in incidents if int(i["incident_id"]) not in hold]
            ok, rej = _load_subset(conn, first,
                                   [a for i, a in by_id_an.items() if i not in hold], tmp)
            print(f"Da nap {len(first)} su co, {ok} ket qua agent vao {DB_PATH}"
                  + (f" ({rej} ket qua bi loai)" if rej else ""))
            if not hold:
                print("Xong. Mo dashboard: python -m streamlit run app/dashboard.py")
                return 0

            print(f"Nho giot {len(hold)} su co, moi {args.every} giay. Ctrl+C de dung.")
            for n, iid in enumerate(hold, 1):
                time.sleep(args.every)
                an = [by_id_an[iid]] if iid in by_id_an else []
                _load_subset(conn, [by_id_inc[iid]], an, tmp)
                a = an[0] if an else {}
                print(f"  [{n}/{len(hold)}] su co #{iid}: {a.get('attack_type', 'chua phan tich')}"
                      f", muc {a.get('severity', '-')}, {a.get('attack_technique') or '-'}")
        print("Xong. Tat ca su co da len dashboard.")
    except KeyboardInterrupt:
        print("\nDung giua chung; cac su co da dua vao van giu trong CSDL.")
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
