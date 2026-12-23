"""Chay toan bo demo bang 1 lenh: doc eve.json -> gom su co -> nap CSDL -> agent phan tich su co moi.

Cach chay (tu thu muc goc ids-agent/, venv dang bat):
    python pipeline/run_demo.py /var/log/suricata/eve.json
    python pipeline/run_demo.py data/sample/eve_sample.json --gap 5 --lookup on

Chi phan tich NHUNG su co CHUA CO ket qua trong bang analyses, nen chay lai nhieu lan trong
ngay (vi du moi dot tan cong trong demo) se khong goi lai LLM cho su co cu, khong ton han muc
Groq/Cloudflare. Nhan dang su co trung theo (src_ip, dst_ip, start_time, end_time) chu khong
theo incident_id, vi group_incidents.py luon danh so lai tu 1 moi lan chay -- co the truyen
toan bo eve.json dang lon dan, hoac chi doan moi cat ra, deu dung.

Dung lai cac ham chinh thuc cua nhom thay vi tu viet lai: app/load_incidents.py (nap su co),
app/load_alerts.py (gan canh bao goc vao su co, cho trang chi tiet tren dashboard),
app/load_analyses.py (nap ket qua phan tich, co kiem tra hop le voi MITRE).

Het han muc nha cung cap LLM (429): dung ngay, nap nhung gi da phan tich xong truoc do.
Chay lai dung lenh nay sau se bo qua su co da co ket qua va lam tiep phan con lai.
"""
import argparse
import json
import sys
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR / "app"))
sys.path.insert(0, str(BASE_DIR / "agent"))

from group_incidents import group_incidents  # noqa: E402  (pipeline/, cung thu muc)
from parse_eve import read_alerts  # noqa: E402

import db  # noqa: E402  (app/)
import load_alerts  # noqa: E402
import load_analyses  # noqa: E402
import load_incidents  # noqa: E402

import llm_provider  # noqa: E402  (agent/)
from analyze_batch import QuotaExceeded  # noqa: E402

TMP_CSV = BASE_DIR / "alerts_tmp.csv"
TMP_INCIDENTS = BASE_DIR / "incidents_tmp.json"
TMP_ANALYSES = BASE_DIR / "analyses_tmp.json"


def existing_incident_id(conn, inc):
    """Tim incident_id da co trong CSDL ung voi cung 1 su co (theo IP + thoi gian). None neu chua co."""
    row = conn.execute(
        "SELECT incident_id FROM incidents WHERE src_ip=? AND dst_ip=? AND start_time=? AND end_time=?",
        (inc["src_ip"], inc["dst_ip"], inc["start"], inc["end"]),
    ).fetchone()
    return row[0] if row else None


def next_incident_id(conn):
    row = conn.execute("SELECT MAX(incident_id) FROM incidents").fetchone()
    return (row[0] or 0) + 1


def already_analyzed(conn, incident_id):
    row = conn.execute("SELECT 1 FROM analyses WHERE incident_id=?", (incident_id,)).fetchone()
    return row is not None


def analyze_with_retry(analyze, inc):
    """Phan tich 1 su co. Neu ket qua hong (JSON sai hoac validate bao loi)
    thi hoi lai model dung 1 lan. Khong bat loi het han muc: de no bay len
    cho vong lap ben ngoai dung nhu cu."""
    result, error, trace = analyze(inc)
    if error:
        print(f"  Su co {inc['incident_id']} loi lan 1 ({error}), thu lai 1 lan...")
        time.sleep(1)
        result, error, trace = analyze(inc)
    return result, error, trace


def main():
    parser = argparse.ArgumentParser(
        description="1 lenh: parse_eve -> group_incidents -> nap CSDL -> agent phan tich su co moi"
    )
    parser.add_argument("eve_file", help="duong dan file eve.json (toan bo hoac doan moi cat ra)")
    parser.add_argument("--gap", type=int, default=5, help="nguong gop su co, phut (mac dinh 5)")
    parser.add_argument("--lookup", choices=["on", "off"], default="on",
                        help="on (mac dinh, khuyen nghi): agent co tra cuu ATT&CK; off: khong tra cuu")
    args = parser.parse_args()

    if args.lookup == "on":
        import analyze_tool
        analyze = analyze_tool.analyze
    else:
        import analyze_batch
        analyze = analyze_batch.analyze_without_lookup

    # Buoc 1: doc va loc canh bao tu eve.json
    alerts_df = read_alerts(args.eve_file)
    if alerts_df.empty:
        print("Khong co canh bao nao trong file, dung lai.")
        return
    alerts_df.to_csv(TMP_CSV, index=False)

    # Buoc 2: gom canh bao thanh su co (danh so tam tu 1, se danh so lai ben duoi)
    incidents = group_incidents(str(TMP_CSV), args.gap)
    print(f"Doc duoc {len(alerts_df)} canh bao, gom thanh {len(incidents)} su co.")

    conn = db.get_connection()
    db.init_db(conn)

    # Buoc 3: danh so lai theo CSDL hien co, chi giu su co thuc su moi
    # Dung bien dem cuc bo (khong hoi lai CSDL moi vong lap), vi cac su co moi
    # chua duoc nap vao CSDL nen MAX(incident_id) se khong doi giua cac vong lap.
    next_id = next_incident_id(conn)
    new_incidents, skip_count = [], 0
    for inc in incidents:
        existing_id = existing_incident_id(conn, inc)
        if existing_id is not None:
            inc["incident_id"] = existing_id
            skip_count += 1
        else:
            inc["incident_id"] = next_id
            next_id += 1
            new_incidents.append(inc)

    if new_incidents:
        TMP_INCIDENTS.write_text(json.dumps(new_incidents, ensure_ascii=False, indent=2), encoding="utf-8")
        n = load_incidents.load_incidents(conn, TMP_INCIDENTS)
        print(f"Da nap {n} su co moi vao CSDL (da co san tu truoc, bo qua: {skip_count}).")
    else:
        print(f"Khong co su co moi (ca {skip_count} su co deu da co san trong CSDL).")

    # Buoc 4: gan canh bao goc vao su co, de dashboard hien duoc bang chung
    total, matched, unmatched = load_alerts.load_alerts(conn, Path(args.eve_file))
    print(f"Da gan {matched}/{total} canh bao goc vao su co ({unmatched} khong khop su co nao).")

    # Buoc 5: agent phan tich cac su co chua co ket qua
    to_analyze = [inc for inc in incidents if not already_analyzed(conn, inc["incident_id"])]
    results, analyzed_count, failed_count = [], 0, 0

    for inc in to_analyze:
        print(f"Dang phan tich su co {inc['incident_id']} ({inc['src_ip']} -> {inc['dst_ip']})...")
        try:
            result, error, _trace = analyze_with_retry(analyze, inc)
        except (*llm_provider.RATE_LIMIT_ERRORS, QuotaExceeded) as e:
            print(f"Het han muc nha cung cap LLM, dung lai: {e}")
            break
        except llm_provider.API_ERRORS as e:
            error, result = f"Nha cung cap tu choi: {e}", None

        if error:
            print(f"  LOI su co {inc['incident_id']}: {error}")
            failed_count += 1
            continue

        results.append(result)
        analyzed_count += 1
        time.sleep(1)  # nghi giua cac lan goi LLM, giong agent/run_all.py

    if results:
        TMP_ANALYSES.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
        ok, rejected = load_analyses.load_analyses(conn, TMP_ANALYSES)
        print(f"Da nap {ok} ket qua phan tich vao CSDL (bi CSDL tu choi vi sai dinh dang: {rejected}).")

    conn.close()
    print()
    print(f"Tong ket: {len(new_incidents)} su co moi, {analyzed_count} phan tich thanh cong, "
          f"{failed_count} loi khi goi agent.")
    print(f"Chay lai dung lenh nay (cung file hoac file lon hon) se tiep tuc tu cho dang do.")


if __name__ == "__main__":
    main()