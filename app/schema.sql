-- Schema CSDL cho IDS/IPS Log Analysis Agent
-- Luu y: SQLite chi kiem tra FOREIGN KEY khi bat PRAGMA foreign_keys = ON
-- (da bat san trong app/db.py -> get_connection()).

CREATE TABLE IF NOT EXISTS incidents (
    incident_id   INTEGER PRIMARY KEY,
    src_ip        TEXT    NOT NULL,
    dst_ip        TEXT    NOT NULL,
    start_time    TEXT    NOT NULL,              -- ISO 8601
    end_time      TEXT    NOT NULL,              -- ISO 8601
    alert_count   INTEGER NOT NULL CHECK (alert_count >= 0),
    signatures    TEXT    NOT NULL,              -- JSON array of string
    dest_ports    TEXT    NOT NULL,              -- JSON array of int
    context       TEXT,                          -- JSON object: ngu canh them tu pipeline (tuy chon)
    CHECK (end_time >= start_time)
);

CREATE TABLE IF NOT EXISTS analyses (
    analysis_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id      INTEGER NOT NULL UNIQUE,    -- moi incident chi co 1 ket qua phan tich hien hanh
    -- Gia tri da chot (ke hoach tuan 2 #2), dong bo voi app/constants.py
    attack_type      TEXT    NOT NULL
                     CHECK (attack_type IN ('port_scan', 'ssh_bruteforce', 'web_attack', 'dos', 'benign')),
    severity         TEXT    NOT NULL
                     CHECK (severity IN ('low', 'medium', 'high')),
    attack_technique TEXT,                       -- vd T1046, T1110.001; NULL khi benign
    mitigation_ids   TEXT,                       -- JSON array ma ATT&CK, vd ["M1031","M1030"] (tuan 2 #3)
    mitigation       TEXT,                       -- bien phap dang chu do agent viet tu ket qua tra cuu
    explanation      TEXT,
    model            TEXT,                       -- ten model/cau hinh sinh ket qua
    processing_ms    INTEGER CHECK (processing_ms >= 0),  -- thoi gian xu ly 1 su co (tuan 3)
    status           TEXT    NOT NULL DEFAULT 'pending'
                     CHECK (status IN ('pending', 'confirmed', 'rejected')),
    created_at       TEXT    NOT NULL DEFAULT (datetime('now', 'localtime')),
    reviewed_at      TEXT,                       -- thoi diem nguoi van hanh confirm/reject
    FOREIGN KEY (incident_id)
        REFERENCES incidents(incident_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_analyses_status   ON analyses(status);
CREATE INDEX IF NOT EXISTS idx_analyses_severity ON analyses(severity);

-- Canh bao goc cua tung su co (tuan 4): de nguoi van hanh doi chieu bang chung.
-- Nap bang app/load_alerts.py tu eve.json, gan vao su co cung cap IP va nam trong khung gio.
CREATE TABLE IF NOT EXISTS alerts (
    alert_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id   INTEGER NOT NULL,
    ts            TEXT    NOT NULL,              -- ISO 8601, gio Viet Nam (cung mui gio voi incidents)
    src_ip        TEXT    NOT NULL,
    src_port      INTEGER,
    dest_ip       TEXT    NOT NULL,
    dest_port     INTEGER,
    proto         TEXT,
    signature_id  INTEGER,
    signature     TEXT,
    category      TEXT,
    severity      INTEGER,                       -- muc do cua Suricata: 1 cao nhat .. 4
    UNIQUE (incident_id, ts, signature_id, src_port, dest_port),
    FOREIGN KEY (incident_id)
        REFERENCES incidents(incident_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_alerts_incident ON alerts(incident_id);

-- Chong trung canh bao goc ke ca khi cong la NULL (canh bao ICMP): UNIQUE cua bang
-- coi hai NULL la khac nhau nen khong chan duoc. app/db.py xoa dong trung cu truoc
-- khi tao chi muc nay, nen CSDL da bi trung van nang cap duoc ma khong loi.
CREATE UNIQUE INDEX IF NOT EXISTS ux_alerts_dedup
ON alerts(incident_id, ts, signature_id, IFNULL(src_port, -1), IFNULL(dest_port, -1));
