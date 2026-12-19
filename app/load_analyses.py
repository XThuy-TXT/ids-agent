"""Nap ket qua phan tich (analysis) tu file JSON vao CSDL.

Moi ban ghi duoc kiem tra truoc khi ghi:
- severity / status thuoc tap gia tri cho phep
- ma technique ton tai trong bang tra cuu MITRE
- moi mitigation_id phai la mitigation cua technique do
Ban ghi sai se bi bo qua va in ra ly do.

Cach dung:
    python app/load_analyses.py
    python app/load_analyses.py duong/dan.json
"""
from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path

from constants import ATTACK_TYPES, SEVERITIES, STATUSES
from db import BASE_DIR, DB_PATH, get_connection, init_db
from mitre import validate_analysis

DEFAULT_ANALYSES_PATH = BASE_DIR / "data" / "sample" / "analyses.json"


def validate_record(rec: dict, known_incidents: set[int]) -> list[str]:
    errors: list[str] = []
    if rec.get("incident_id") not in known_incidents:
        errors.append(f"incident_id {rec.get('incident_id')} chua co trong bang incidents")
    if rec.get("attack_type") not in ATTACK_TYPES:
        errors.append(f"attack_type khong nam trong bo da chot {ATTACK_TYPES}: {rec.get('attack_type')!r}")
    if rec.get("attack_type") == "benign" and rec.get("attack_technique"):
        errors.append("benign thi khong co attack_technique (de null)")
    pm = rec.get("processing_ms")
    if pm is not None and (not isinstance(pm, (int, float)) or pm < 0):
        errors.append(f"processing_ms phai la so >= 0: {pm!r}")
    if rec.get("severity") not in SEVERITIES:
        errors.append(f"severity khong hop le: {rec.get('severity')!r}")
    if rec.get("status", "pending") not in STATUSES:
        errors.append(f"status khong hop le: {rec.get('status')!r}")
    errors += validate_analysis(rec.get("attack_technique"), rec.get("mitigation_ids") or [])
    return errors


def load_analyses(conn: sqlite3.Connection, path: Path) -> tuple[int, int]:
    analyses = json.loads(path.read_text(encoding="utf-8"))
    known = {r[0] for r in conn.execute("SELECT incident_id FROM incidents")}

    rows, skipped = [], 0
    for rec in analyses:
        errors = validate_record(rec, known)
        if errors:
            skipped += 1
            print(f"[BO QUA] incident {rec.get('incident_id')}:")
            for e in errors:
                print(f"   - {e}")
            continue
        rows.append(
            (
                rec["incident_id"],
                rec["attack_type"],
                rec["severity"],
                rec.get("attack_technique"),
                json.dumps(rec.get("mitigation_ids") or [], ensure_ascii=False),
                rec.get("mitigation"),
                rec.get("explanation"),
                rec.get("model"),
                None if rec.get("processing_ms") is None else int(rec["processing_ms"]),
                rec.get("status", "pending"),
            )
        )

    # UNIQUE(incident_id) + ON CONFLICT => chay lai nhieu lan khong bi nhan doi.
    conn.executemany(
        """
        INSERT INTO analyses
            (incident_id, attack_type, severity, attack_technique,
             mitigation_ids, mitigation, explanation, model, processing_ms, status)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(incident_id) DO UPDATE SET
            attack_type      = excluded.attack_type,
            severity         = excluded.severity,
            attack_technique = excluded.attack_technique,
            mitigation_ids   = excluded.mitigation_ids,
            mitigation       = excluded.mitigation,
            explanation      = excluded.explanation,
            model            = excluded.model,
            processing_ms    = excluded.processing_ms,
            status           = excluded.status,
            created_at       = datetime('now', 'localtime'),
            reviewed_at      = NULL
        """,
        rows,
    )
    conn.commit()
    return len(rows), skipped


def main() -> None:
    parser = argparse.ArgumentParser(description="Nap analysis vao SQLite")
    parser.add_argument("path", nargs="?", type=Path, default=DEFAULT_ANALYSES_PATH)
    args = parser.parse_args()

    if not DB_PATH.exists():
        raise FileNotFoundError(
            f"Khong tim thay database: {DB_PATH}. Hay chay load_incidents.py truoc."
        )
    if not args.path.exists():
        raise FileNotFoundError(f"Khong tim thay file: {args.path}")

    conn = get_connection()
    try:
        init_db(conn)
        ok, skipped = load_analyses(conn, args.path)
        print(f"Da nap {ok} analysis vao {DB_PATH} (bo qua {skipped} ban ghi loi)")
    finally:
        conn.close()


if __name__ == "__main__":
    main()
