"""Cac cau truy van SQLite dung chung.

ip_history(): cong cu "tra lich su IP" cho agent (ke hoach tuan 3, TV2 nho TV3).
TV2 goi ham nay roi dua ket qua (dang dict, JSON duoc) cho LLM.

Thu nhanh:
    python app/queries.py 192.168.56.10
    python app/queries.py 192.168.56.10 --before 5
"""
from __future__ import annotations

import argparse
import json
import sqlite3
from typing import Optional

from db import get_connection

IP_HISTORY_SQL = """
SELECT
    i.incident_id,
    i.start_time,
    i.end_time,
    i.dst_ip,
    i.alert_count,
    a.attack_type,
    a.severity,
    a.status
FROM incidents i
LEFT JOIN analyses a ON a.incident_id = i.incident_id
WHERE i.src_ip = :ip
  AND (:before_id IS NULL OR i.incident_id <> :before_id)
  AND (:before_time IS NULL OR i.start_time < :before_time)
ORDER BY i.start_time DESC
LIMIT :limit
"""


def ip_history(
    conn: sqlite3.Connection,
    ip: str,
    before_incident_id: Optional[int] = None,
    limit: int = 20,
) -> dict:
    """Lich su cua mot IP nguon trong CSDL.

    before_incident_id: chi lay cac su co bat dau TRUOC su co nay (khong tinh chinh no),
    de agent khong "nhin thay tuong lai" khi danh gia.

    Tra ve:
    {
      "ip": "192.168.56.10",
      "previous_incidents": 3,
      "by_attack_type": {"port_scan": 2, "chua_phan_tich": 1},
      "confirmed_by_operator": 1,      # so lan nguoi van hanh da xac nhan la tan cong
      "rejected_by_operator": 0,
      "first_seen": "...", "last_seen": "...",
      "recent": [ {incident_id, start_time, dst_ip, alert_count, attack_type, severity, status}, ... ]
    }
    """
    before_time = None
    if before_incident_id is not None:
        row = conn.execute("SELECT start_time FROM incidents WHERE incident_id = ?",
                           (before_incident_id,)).fetchone()
        before_time = row[0] if row else None

    cur = conn.execute(IP_HISTORY_SQL, {
        "ip": ip, "before_id": before_incident_id, "before_time": before_time, "limit": limit,
    })
    cols = [d[0] for d in cur.description]
    rows = [dict(zip(cols, r)) for r in cur.fetchall()]

    by_type: dict = {}
    for r in rows:
        key = r["attack_type"] or "chua_phan_tich"
        by_type[key] = by_type.get(key, 0) + 1

    return {
        "ip": ip,
        "previous_incidents": len(rows),
        "by_attack_type": by_type,
        "confirmed_by_operator": sum(r["status"] == "confirmed" for r in rows),
        "rejected_by_operator": sum(r["status"] == "rejected" for r in rows),
        "first_seen": rows[-1]["start_time"] if rows else None,
        "last_seen": rows[0]["start_time"] if rows else None,
        "recent": rows[:5],
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Tra lich su mot IP nguon")
    ap.add_argument("ip")
    ap.add_argument("--before", type=int, help="Chi tinh cac su co truoc incident_id nay")
    args = ap.parse_args()
    conn = get_connection()
    try:
        print(json.dumps(ip_history(conn, args.ip, args.before), ensure_ascii=False, indent=2))
    finally:
        conn.close()


if __name__ == "__main__":
    main()
