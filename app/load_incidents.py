"""Nap danh sach su co (incident) tu file JSON vao CSDL.

Cach dung:
    python app/load_incidents.py                 # nap file mac dinh
    python app/load_incidents.py --reset         # xoa bang cu, tao lai theo schema moi
    python app/load_incidents.py duong/dan.json  # nap file khac
"""
from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path

from db import BASE_DIR, DB_PATH, get_connection, init_db

DEFAULT_INCIDENTS_PATH = BASE_DIR / "data" / "sample" / "incidents_fake.json"


def load_incidents(conn: sqlite3.Connection, path: Path) -> int:
    incidents = json.loads(path.read_text(encoding="utf-8"))
    rows = [
        (
            inc["incident_id"],
            inc["src_ip"],
            inc["dst_ip"],
            inc["start"],  # JSON giu ten "start"/"end" theo docs/schema.md
            inc["end"],
            inc["alert_count"],
            json.dumps(inc["signatures"], ensure_ascii=False),
            json.dumps(inc["dest_ports"]),
            json.dumps(inc["context"], ensure_ascii=False) if inc.get("context") else None,
        )
        for inc in incidents
    ]
    # UPSERT thay cho INSERT OR REPLACE: REPLACE xoa dong cu roi chen lai,
    # khi bat foreign key + ON DELETE CASCADE se xoa luon analysis cua incident.
    conn.executemany(
        """
        INSERT INTO incidents
            (incident_id, src_ip, dst_ip, start_time, end_time,
             alert_count, signatures, dest_ports, context)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(incident_id) DO UPDATE SET
            src_ip      = excluded.src_ip,
            dst_ip      = excluded.dst_ip,
            start_time  = excluded.start_time,
            end_time    = excluded.end_time,
            alert_count = excluded.alert_count,
            signatures  = excluded.signatures,
            dest_ports  = excluded.dest_ports,
            context     = excluded.context
        """,
        rows,
    )
    conn.commit()
    return len(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description="Nap incident vao SQLite")
    parser.add_argument("path", nargs="?", type=Path, default=DEFAULT_INCIDENTS_PATH)
    parser.add_argument("--reset", action="store_true",
                        help="Xoa bang cu va tao lai theo schema.sql")
    args = parser.parse_args()

    if not args.path.exists():
        raise FileNotFoundError(f"Khong tim thay: {args.path}")

    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = get_connection()
    try:
        init_db(conn, reset=args.reset)
        n = load_incidents(conn, args.path)
        print(f"Da nap {n} su co tu {args.path.name} vao {DB_PATH}")
    finally:
        conn.close()


if __name__ == "__main__":
    main()
