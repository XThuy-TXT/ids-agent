"""Ham dung chung de ket noi va khoi tao CSDL SQLite."""
from __future__ import annotations

import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "app" / "ids.db"
SCHEMA_PATH = BASE_DIR / "app" / "schema.sql"


def get_connection(db_path: Path = DB_PATH) -> sqlite3.Connection:
    """Mo ket noi va bat kiem tra khoa ngoai (SQLite mac dinh TAT)."""
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(conn: sqlite3.Connection, reset: bool = False) -> None:
    """Tao bang theo schema.sql. reset=True se xoa bang cu va tao lai.

    Can reset khi schema thay doi, vi CREATE TABLE IF NOT EXISTS
    khong cap nhat bang da ton tai.
    """
    if reset:
        conn.executescript(
            """
            DROP TABLE IF EXISTS alerts;
            DROP TABLE IF EXISTS analyses;
            DROP TABLE IF EXISTS incidents;
            """
        )
    conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
    migrate(conn)
    conn.commit()


# Cot them vao sau khi bang da ton tai: {bang: [(ten cot, dinh nghia)]}
_ADDED_COLUMNS = {
    "incidents": [("context", "TEXT")],
    "analyses": [("mitigation", "TEXT"), ("processing_ms", "INTEGER")],
}


def migrate(conn: sqlite3.Connection) -> None:
    """Them cac cot moi vao CSDL cu ma khong mat du lieu.

    Luu y: SQLite khong sua duoc rang buoc CHECK cua bang da co. Muon ap dung
    rang buoc moi (vd bo nhan 'critical') thi chay load_incidents.py --reset.
    """
    for table, columns in _ADDED_COLUMNS.items():
        existing = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
        for name, ddl in columns:
            if name not in existing:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}")
