"""Nap canh bao goc tu eve.json vao bang alerts, gan vao su co da co trong CSDL.

Ke hoach tuan 4 (TV3): trang chi tiet su co hien cac canh bao goc.
Doc eve.json bang ham read_alerts cua pipeline/parse_eve.py (TV1) de khong
viet lai bo doc log. Moi canh bao duoc gan vao su co co cung cap
(IP nguon, IP dich) va thoi diem nam trong [start_time, end_time].

Vi du:
    python app/load_alerts.py data/sample/eve_sample.json
    python app/load_alerts.py D:/suricata/log/eve.json --reset   # xoa canh bao cu truoc khi nap
"""
from __future__ import annotations

import argparse
import sys
from bisect import bisect_right
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

import pandas as pd

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR / "app"))
sys.path.insert(0, str(BASE_DIR / "pipeline"))

from db import get_connection, init_db  # noqa: E402
from parse_eve import read_alerts  # noqa: E402  (bo doc log cua TV1)

DEFAULT_EVE_PATH = BASE_DIR / "data" / "sample" / "eve_sample.json"
# Sai so cho phep khi so thoi diem: timestamp su co co the bi lam tron.
TOLERANCE = timedelta(seconds=1)


def _to_dt(value) -> datetime | None:
    try:
        ts = pd.Timestamp(value)
    except (TypeError, ValueError):
        return None
    if pd.isna(ts):
        return None
    if ts.tzinfo is not None:
        ts = ts.tz_convert("Asia/Ho_Chi_Minh").tz_localize(None)
    return ts.to_pydatetime()


def _int_or_none(value):
    return None if pd.isna(value) else int(value)


def load_incident_windows(conn):
    """{(src, dst): [(start, end, incident_id), ...]} sap theo start."""
    windows = defaultdict(list)
    for iid, src, dst, start, end in conn.execute(
        "SELECT incident_id, src_ip, dst_ip, start_time, end_time FROM incidents"
    ):
        s, e = _to_dt(start), _to_dt(end)
        if s and e:
            windows[(src, dst)].append((s, e, iid))
    for lst in windows.values():
        lst.sort()
    return windows


def match_incident(windows, src, dst, ts) -> int | None:
    lst = windows.get((src, dst))
    if not lst:
        return None
    starts = [w[0] - TOLERANCE for w in lst]
    i = bisect_right(starts, ts) - 1
    # Kiem tra vai cua so gan nhat (cac dot cung cap IP khong chong nhau,
    # nhung giu vong lap ngan cho an toan).
    for j in range(max(i, 0), min(i + 2, len(lst))):
        s, e, iid = lst[j]
        if s - TOLERANCE <= ts <= e + TOLERANCE:
            return iid
    return None


def load_alerts(conn, eve_path: Path) -> tuple[int, int, int]:
    """Tra ve (so canh bao doc duoc, so da gan vao su co, so khong khop su co nao)."""
    df = read_alerts(str(eve_path))
    windows = load_incident_windows(conn)
    rows, unmatched = [], 0
    for r in df.itertuples(index=False):
        ts = _to_dt(r.timestamp)
        if ts is None:
            unmatched += 1
            continue
        iid = match_incident(windows, r.src_ip, r.dest_ip, ts)
        if iid is None:
            unmatched += 1
            continue
        rows.append((
            iid, ts.isoformat(), r.src_ip, _int_or_none(r.src_port), r.dest_ip,
            _int_or_none(r.dest_port), r.proto, _int_or_none(r.signature_id),
            r.signature, r.category or None, _int_or_none(r.severity),
        ))
    # Khong dua vao UNIQUE cua bang: SQLite coi hai NULL la khac nhau, nen canh bao ICMP
    # (khong co cong) bi nhan doi moi lan nap lai. So sanh bang IS de NULL khop NULL.
    conn.executemany(
        """
        INSERT INTO alerts
            (incident_id, ts, src_ip, src_port, dest_ip, dest_port, proto,
             signature_id, signature, category, severity)
        SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11
        WHERE NOT EXISTS (
            SELECT 1 FROM alerts
            WHERE incident_id = ?1 AND ts = ?2 AND signature_id IS ?8
              AND src_port IS ?4 AND dest_port IS ?6
        )
        """,
        rows,
    )
    conn.commit()
    return len(df), len(rows), unmatched


def main() -> None:
    parser = argparse.ArgumentParser(description="Nap canh bao goc tu eve.json vao CSDL")
    parser.add_argument("path", nargs="?", type=Path, default=DEFAULT_EVE_PATH)
    parser.add_argument("--reset", action="store_true", help="Xoa het canh bao cu truoc khi nap")
    args = parser.parse_args()

    if not args.path.exists():
        parser.error(f"Khong tim thay {args.path}")

    conn = get_connection()
    try:
        init_db(conn)
        if args.reset:
            conn.execute("DELETE FROM alerts")
        total, matched, unmatched = load_alerts(conn, args.path)
        n_inc = conn.execute("SELECT COUNT(DISTINCT incident_id) FROM alerts").fetchone()[0]
    finally:
        conn.close()

    print(f"Doc {total} canh bao tu {args.path}")
    print(f"Gan {matched} canh bao vao {n_inc} su co; {unmatched} canh bao khong khop su co nao")
    if unmatched and matched == 0:
        print("Goi y: nap su co tu cung file eve.json truoc (parse_eve -> group_incidents -> load_incidents).")


if __name__ == "__main__":
    main()
