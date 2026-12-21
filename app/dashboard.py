"""Dashboard Streamlit cho IDS/IPS Log Analysis Agent.

Nguoi dung chinh: nguoi van hanh (SOC) duyet ket qua phan tich cua AI.
Bo cuc: hang doi su co ben trai, chi tiet + quyet dinh ben phai.

Chay: streamlit run app/dashboard.py
"""
from __future__ import annotations

import json
from datetime import datetime
from html import escape

import pandas as pd
import streamlit as st

from db import DB_PATH, get_connection, init_db
from mitre import (
    mitigation_info,
    mitigation_url,
    technique_info,
    technique_url,
)

# =========================
# 1. Cau hinh va tu dien hien thi
# =========================

st.set_page_config(
    page_title="Duyệt sự cố IDS",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# Bo muc do da chot (tuan 2 #2). "critical" chi con de hien thi du lieu cu.
SEVERITY_ORDER = ["high", "medium", "low"]
SEVERITY_VI = {
    "critical": "Nghiêm trọng",
    "high": "Cao",
    "medium": "Trung bình",
    "low": "Thấp",
}
STATUS_VI = {
    "pending": "Chờ duyệt",
    "confirmed": "Đã xác nhận",
    "rejected": "Đã bác bỏ",
}
ATTACK_VI = {
    "port_scan": "Quét cổng",
    "web_attack": "Tấn công web",
    "ssh_bruteforce": "Dò mật khẩu SSH",
    "dos": "Từ chối dịch vụ",
    "benign": "Bình thường (không phải tấn công)",
}


def attack_label(value) -> str:
    if not isinstance(value, str) or not value:
        return "Chưa phân tích"
    return ATTACK_VI.get(value, value.replace("_", " ").capitalize())


def incident_title(attack_type, context) -> str:
    """Ten hien thi: loai tan cong cua AI; neu chua co thi lay nhom canh bao Suricata."""
    if isinstance(attack_type, str) and attack_type:
        return attack_label(attack_type)
    cats = parse_json(context, {}).get("categories") or []
    return str(cats[0]) if cats else "Sự cố chưa có kết luận"


def fmt_time(value: str, with_date: bool = True) -> str:
    try:
        t = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return str(value)
    return t.strftime("%d/%m %H:%M:%S" if with_date else "%H:%M:%S")


def fmt_duration(start: str, end: str) -> str:
    try:
        secs = int((datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds())
    except (TypeError, ValueError):
        return ""
    if secs < 60:
        return f"{secs} giây"
    m, s = divmod(secs, 60)
    if m < 60:
        return f"{m} phút {s} giây" if s else f"{m} phút"
    h, m = divmod(m, 60)
    return f"{h} giờ {m} phút"


def parse_json(value, default):
    if not isinstance(value, str) or not value:
        return default
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        return default


# =========================
# 2. Giao dien: font, mau, kieu
# =========================
# Toan bo du lieu tu log (signature, URL, user-agent...) do ke tan cong kiem soat,
# nen moi chuoi dua vao HTML deu phai qua escape().

st.html(
    """
<style>
@import url('https://fonts.googleapis.com/css2?family=Be+Vietnam+Pro:wght@400;500;600;700&family=JetBrains+Mono:wght@400;600&display=swap');

:root {
  --fog: #EDF0F2;
  --paper: #FFFFFF;
  --ink: #16202A;
  --slate: #4A5764;
  --muted: #6B7785;
  --rule: #D3DAE0;
  --pine: #1E6B52;
  --pine-bg: #E2F1EA;
  --sev-low-bg: #E4EEF5;
  --sev-medium-bg: #FBF1DC;
  --sev-high-bg: #FBE6E1;
  --sev-critical-bg: #F6DEE6;
  --sev-low: #3B7EA1;
  --sev-medium: #B07A0A;
  --sev-high: #C23B22;
  --sev-critical: #7A1035;
  --mono: 'JetBrains Mono', ui-monospace, Consolas, monospace;
}

html, body, .stApp, [data-testid="stAppViewContainer"] {
  background: var(--fog);
  color: var(--ink);
  font-family: 'Be Vietnam Pro', system-ui, sans-serif;
}
.stApp p, .stApp li, .stApp label, .stApp button, .stApp input {
  font-family: 'Be Vietnam Pro', system-ui, sans-serif;
}
.block-container { padding-top: 1.5rem; padding-bottom: 3rem; max-width: 1400px; }
header[data-testid="stHeader"] { background: transparent; }

.mono { font-family: var(--mono); font-feature-settings: "zero" 1; }

/* ---------- Dau trang ---------- */
.top { display: flex; flex-wrap: wrap; align-items: end; justify-content: space-between; gap: 1rem 2rem; margin-bottom: .25rem; }
.top h1 { font-size: 1.6rem; font-weight: 700; letter-spacing: -0.01em; margin: 0; padding: 0; line-height: 1.2; color: var(--ink); }
.top .sub { color: var(--slate); font-size: .95rem; margin-top: .2rem; }
.kpis { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: .75rem; margin: 1rem 0 .6rem; }
.kpi { background: var(--paper); border: 1px solid var(--rule); border-radius: 10px; padding: .85rem 1rem; }
.kpi .num { font-size: 1.9rem; font-weight: 700; line-height: 1.1; color: var(--ink); font-variant-numeric: tabular-nums; }
.kpi .lbl { font-size: .9rem; color: var(--slate); margin-top: .15rem; }
.kpi.hot { border-color: var(--sev-high); background: var(--sev-high-bg); }
.kpi.hot .num { color: var(--sev-high); }
.kpi.good .num { color: var(--pine); }
@media (max-width: 760px) { .kpis { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
.progress-row { display: flex; align-items: center; gap: 1rem; font-size: .9rem; color: var(--slate); margin-bottom: 1.25rem; }
.progress-row .bar { flex: 1; }
.progress-row b { color: var(--ink); }
.bar { display: flex; height: 8px; border-radius: 4px; overflow: hidden; background: var(--rule); }
.bar span { display: block; height: 100%; }
.bar .ok { background: var(--pine); }
.bar .no { background: var(--slate); }

/* ---------- Hang doi ---------- */
.qhead { font-weight: 700; font-size: 1.1rem; margin: 0 0 .1rem; }
.qnote { color: var(--slate); font-size: .9rem; }

[class*="st-key-row-"] { position: relative; gap: 0; }
[class*="st-key-pick-"] { position: absolute !important; inset: 0; z-index: 2; margin: 0; }
[class*="st-key-pick-"] .stButton, [class*="st-key-pick-"] button {
  width: 100%; height: 100%; min-height: 0; opacity: 0; cursor: pointer;
}
[class*="st-key-row-"]:has(button:focus-visible) .qi { outline: 2px solid var(--ink); outline-offset: 2px; }

.qi {
  display: grid; grid-template-columns: 4px 1fr auto; column-gap: .75rem;
  background: var(--paper); border: 1px solid var(--rule); border-radius: 6px;
  padding: .8rem .9rem .8rem 0; overflow: hidden; row-gap: .1rem;
}
[class*="st-key-row-"]:hover .qi { border-color: var(--slate); }
.qi.sel { border-color: var(--ink); box-shadow: inset 0 0 0 1px var(--ink); background: #F7F9FA; }
.qi.done { background: transparent; }
.qi.done .qtitle { color: var(--slate); font-weight: 500; }
.qi .edge { grid-row: 1 / span 2; border-radius: 0 2px 2px 0; }
.qtitle { font-weight: 600; font-size: 1.02rem; line-height: 1.35; }
.qid { color: var(--muted); font-weight: 400; font-size: .9rem; }
.qmeta { grid-column: 2 / span 2; color: var(--slate); font-size: .88rem; line-height: 1.5; margin-top: .2rem; }
.qmeta .mono { color: var(--ink); font-size: .85rem; }
.qline { display: flex; flex-wrap: wrap; gap: .3rem .75rem; align-items: center; margin-top: .35rem; }
.qcount { font-size: .85rem; color: var(--slate); text-align: right; white-space: nowrap; }
.qcount b { font-family: var(--mono); font-size: .95rem; color: var(--ink); }

/* ---------- Muc do / trang thai ---------- */
.sev { display: inline-flex; align-items: center; gap: .35rem; font-weight: 600; font-size: .82rem;
  padding: .12rem .55rem; border-radius: 999px; line-height: 1.4; }
.sev::before { content: ""; width: .5rem; height: .5rem; border-radius: 50%; background: currentColor; }
.sev.sev-low { color: var(--sev-low); background: var(--sev-low-bg); } .edge.sev-low { background: var(--sev-low); }
.sev.sev-medium { color: var(--sev-medium); background: var(--sev-medium-bg); } .edge.sev-medium { background: var(--sev-medium); }
.sev.sev-high { color: var(--sev-high); background: var(--sev-high-bg); } .edge.sev-high { background: var(--sev-high); }
.sev.sev-critical { color: var(--sev-critical); background: var(--sev-critical-bg); } .edge.sev-critical { background: var(--sev-critical); }
.edge { width: 4px; }
.edge.sev-none { background: var(--rule); }
.st-pill { font-size: .8rem; padding: .1rem .55rem; border-radius: 999px; border: 1px solid var(--rule); color: var(--slate); white-space: nowrap; }
.st-pill.confirmed { border-color: var(--pine); color: var(--pine); background: var(--pine-bg); }
.st-pill.rejected { background: var(--fog); }
.st-pill.pending { border-color: var(--ink); color: var(--ink); }

/* ---------- Chi tiet: duong ket noi ---------- */
.case { background: var(--paper); border: 1px solid var(--rule); border-radius: 10px; padding: 1.5rem 1.75rem 1.25rem; }
.case-top { display: flex; flex-wrap: wrap; gap: .5rem 1rem; align-items: center; color: var(--slate); font-size: .9rem; }
.case h2 { font-size: 1.45rem; font-weight: 700; margin: .35rem 0 1.25rem; padding: 0; letter-spacing: -0.01em; color: var(--ink); }

.flow { display: grid; grid-template-columns: auto 1fr auto; align-items: center; gap: .75rem; }
.flow .end .ip { font-family: var(--mono); font-size: clamp(1.15rem, 2.4vw, 1.75rem); font-weight: 600; line-height: 1.1; color: var(--ink); }
.flow .end .role { font-size: .8rem; color: var(--slate); margin-top: .25rem; }
.flow .end.dst { text-align: right; }
.wire { position: relative; min-width: 0; height: 2.6rem; display: flex; align-items: center; justify-content: center; }
.wire::before { content: ""; position: absolute; left: 0; right: 10px; top: 50%; border-top: 2px solid var(--ink); }
.wire::after { content: ""; position: absolute; right: 0; top: 50%; transform: translateY(-50%);
  border-left: 11px solid var(--ink); border-top: 6px solid transparent; border-bottom: 6px solid transparent; }
.wire .ports { position: relative; background: var(--paper); padding: 0 .6rem; font-family: var(--mono); font-size: .85rem;
  max-width: 85%; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.facts { display: flex; flex-wrap: wrap; gap: .25rem 1.75rem; margin-top: 1.1rem; padding-top: .9rem; border-top: 1px solid var(--rule); font-size: .9rem; color: var(--slate); }
.facts b { color: var(--ink); font-weight: 600; }

.case { container-type: inline-size; }
@container (max-width: 560px) {
  .flow { grid-template-columns: 1fr; gap: .4rem; }
  .flow .end.dst { text-align: left; }
  .wire { height: 2rem; }
  .wire .ports { max-width: 100%; }
}
@media (max-width: 640px) {
  .case { padding: 1.1rem 1rem; }
}

/* ---------- Ket luan AI ---------- */
.verdict { margin-top: 1.25rem; padding: 1.1rem 1.25rem; border-radius: 8px; background: var(--fog); }
.verdict .who { font-size: .85rem; color: var(--slate); margin-bottom: .35rem; }
.verdict .what { font-size: 1.1rem; font-weight: 600; line-height: 1.4; }
.verdict p { margin: .5rem 0 0; line-height: 1.6; max-width: 68ch; }
.verdict .mitre { margin-top: .6rem; font-size: .9rem; }
.verdict a { color: var(--ink); }
.reviewed { font-size: .9rem; color: var(--slate); margin: .6rem 0 0; }
.mit-text { margin: 0 0 .75rem; line-height: 1.6; max-width: 68ch; }

/* ---------- Bang chung / bien phap ---------- */
.sect { font-weight: 700; font-size: 1.1rem; margin: 0 0 .25rem; }
.sect-note { color: var(--slate); font-size: .9rem; margin: 0 0 .9rem; }
[class*="st-key-panel-"] {
  background: var(--paper); border: 1px solid var(--rule); border-radius: 10px;
  padding: 1.25rem 1.5rem; margin-top: .25rem;
}
.st-key-panel-decide { border-color: var(--ink); border-width: 2px; }
.decide-help { display: grid; grid-template-columns: 1fr 1fr; gap: .75rem; margin: 0 0 .25rem; font-size: .9rem; color: var(--slate); line-height: 1.5; }
.decide-help b { color: var(--ink); }
@media (max-width: 640px) { .decide-help { grid-template-columns: 1fr; } [class*="st-key-panel-"] { padding: 1rem; } }
.sig { margin-bottom: .7rem; }
.sig .name { font-family: var(--mono); font-size: .88rem; line-height: 1.4; word-break: break-word; }
.sig .row { display: flex; align-items: center; gap: .6rem; margin-top: .25rem; }
.sig .track { flex: 1; height: 6px; background: var(--rule); border-radius: 3px; overflow: hidden; }
.sig .fill { height: 100%; background: var(--ink); }
.sig .n { font-family: var(--mono); font-size: .8rem; color: var(--slate); min-width: 3ch; text-align: right; }
.kv { display: grid; grid-template-columns: minmax(8rem, max-content) 1fr; gap: .55rem 1.25rem; font-size: .92rem; padding-top: 1rem; border-top: 1px solid var(--rule); }
.kv dt { color: var(--slate); }
.kv dd { margin: 0; word-break: break-word; }
.chips { display: flex; flex-wrap: wrap; gap: .35rem; }
.chip { font-family: var(--mono); font-size: .8rem; padding: .1rem .45rem; border-radius: 4px; background: var(--fog); border: 1px solid var(--rule); }
.warn { color: var(--sev-high); font-weight: 600; }

ol.mit { margin: 0; padding-left: 1.3rem; }
ol.mit li { margin-bottom: .75rem; line-height: 1.55; max-width: 72ch; }
ol.mit a { color: var(--ink); font-weight: 600; }
ol.mit .id { font-family: var(--mono); font-size: .8rem; color: var(--slate); }

/* ---------- Nut quyet dinh ---------- */
.st-key-act-confirm button, .st-key-act-reject button { min-height: 2.9rem; font-size: 1rem; }
.st-key-act-confirm button {
  background: var(--pine); border-color: var(--pine); color: #fff; font-weight: 600;
}
.st-key-act-confirm button:hover { background: #17573F; border-color: #17573F; color: #fff; }
.st-key-act-reject button { border-color: var(--ink); color: var(--ink); font-weight: 600; background: var(--paper); }
.st-key-act-reject button:hover { border-color: var(--sev-high); color: var(--sev-high); }
.stButton button:focus-visible { outline: 2px solid var(--ink) !important; outline-offset: 2px; }

.empty { padding: 2rem 1.5rem; border: 1px dashed var(--rule); border-radius: 10px; color: var(--slate); line-height: 1.6; }
.empty b { color: var(--ink); }

/* ---------- Tuan 4: su co moi / muc cao cho duyet ---------- */
.qi.urgent { background: var(--sev-high-bg); border-color: var(--sev-high); }
.qi.urgent.sel { box-shadow: inset 0 0 0 1px var(--sev-high); }
.st-pill.new { border-color: var(--ink); background: var(--ink); color: var(--paper); font-weight: 600; }
.refresh-note { color: var(--muted); font-size: .82rem; }
</style>
"""
)

# Thong bao sau khi xac nhan/bac bo (luu qua st.rerun)
if "flash" in st.session_state:
    st.toast(st.session_state.pop("flash"))

if not DB_PATH.exists():
    st.html(
        f"""<div class="empty"><b>Chưa có cơ sở dữ liệu sự cố.</b><br>
        Không tìm thấy <span class="mono">{escape(str(DB_PATH))}</span>.
        Chạy hai lệnh sau rồi tải lại trang:<br>
        <span class="mono">python app/load_incidents.py --reset</span><br>
        <span class="mono">python app/load_analyses.py</span></div>"""
    )
    st.stop()


# =========================
# 3. Doc / ghi du lieu
# =========================

def load_data() -> pd.DataFrame:
    conn = get_connection()
    try:
        init_db(conn)  # tao bang neu thieu + them cot moi cho CSDL cu
        return pd.read_sql_query(
            """
            SELECT
                i.incident_id, i.src_ip, i.dst_ip,
                i.start_time, i.end_time, i.alert_count,
                i.signatures, i.dest_ports, i.context,
                a.analysis_id, a.attack_type, a.severity,
                a.attack_technique, a.mitigation_ids, a.mitigation, a.explanation,
                a.model, a.processing_ms, a.status, a.created_at, a.reviewed_at
            FROM incidents i
            LEFT JOIN analyses a ON a.incident_id = i.incident_id
            ORDER BY i.incident_id
            """,
            conn,
        )
    finally:
        conn.close()


def load_alerts_for(incident_id: int) -> pd.DataFrame:
    """Canh bao goc cua mot su co (bang alerts, nap bang app/load_alerts.py)."""
    conn = get_connection()
    try:
        return pd.read_sql_query(
            """
            SELECT ts, signature, signature_id, severity, proto,
                   src_ip, src_port, dest_ip, dest_port, category
            FROM alerts WHERE incident_id = ? ORDER BY ts
            """,
            conn,
            params=(incident_id,),
        )
    except Exception:  # CSDL cu chua co bang alerts
        return pd.DataFrame()
    finally:
        conn.close()


def db_fingerprint() -> tuple:
    """Thay doi khi co su co / ket qua phan tich moi hoac trang thai duoc duyet."""
    conn = get_connection()
    try:
        return tuple(conn.execute(
            """
            SELECT (SELECT COUNT(*) FROM incidents),
                   (SELECT COALESCE(MAX(incident_id), 0) FROM incidents),
                   (SELECT COUNT(*) FROM analyses),
                   (SELECT COALESCE(MAX(analysis_id), 0) FROM analyses),
                   (SELECT COALESCE(MAX(created_at), '') FROM analyses),
                   (SELECT COALESCE(MAX(reviewed_at), '') FROM analyses)
            """
        ).fetchone())
    finally:
        conn.close()


def set_status(analysis_id: int, status: str) -> None:
    conn = get_connection()
    try:
        if status == "pending":
            conn.execute(
                "UPDATE analyses SET status = 'pending', reviewed_at = NULL WHERE analysis_id = ?",
                (analysis_id,),
            )
        else:
            conn.execute(
                """
                UPDATE analyses
                SET status = ?, reviewed_at = datetime('now', 'localtime')
                WHERE analysis_id = ?
                """,
                (status, analysis_id),
            )
        conn.commit()
    finally:
        conn.close()


df = load_data()

# Su co moi: xuat hien sau lan tai dau tien cua phien nay, giu nhan "Mới" den khi mo xem.
current_ids = set(int(x) for x in df["incident_id"])
if "seen_ids" not in st.session_state:
    st.session_state["seen_ids"] = current_ids
    st.session_state["new_ids"] = set()
else:
    arrived = current_ids - st.session_state["seen_ids"]
    if arrived:
        st.session_state["new_ids"] |= arrived
        st.session_state["seen_ids"] |= arrived
        n_high = int(df[df["incident_id"].isin(arrived) & (df["severity"] == "high")].shape[0])
        st.toast(
            f"Có {len(arrived)} sự cố mới" + (f", {n_high} mức cao" if n_high else ""),
            icon=":material/notification_important:" if n_high else ":material/notifications:",
        )
new_ids = st.session_state["new_ids"] & current_ids

# Thu tu hang doi: viec can lam truoc dung dau.
# Cho duyet -> chua phan tich -> da duyet; trong moi nhom: muc do cao truoc, roi moi nhat truoc.
df["_group"] = df["status"].map({"pending": 0, "confirmed": 2, "rejected": 2}).fillna(1)
df["_sev"] = df["severity"].map({s: i for i, s in enumerate(SEVERITY_ORDER)}).fillna(len(SEVERITY_ORDER))
df = df.sort_values(["_group", "_sev", "start_time"], ascending=[True, True, False]).reset_index(drop=True)


# =========================
# 4. Dau trang + tien do duyet
# =========================

analysed = df[df["analysis_id"].notna()]
n_total = len(analysed)
n_ok = int((analysed["status"] == "confirmed").sum())
n_no = int((analysed["status"] == "rejected").sum())
n_wait = n_total - n_ok - n_no
n_unanalysed = len(df) - n_total


def pct(n: int) -> float:
    return 100 * n / n_total if n_total else 0


n_urgent = int(
    ((analysed["status"] == "pending") & analysed["severity"].isin(["high"])).sum()
)
wait_extra = f" (+{n_unanalysed} chưa phân tích)" if n_unanalysed else ""

st.html(
    f"""
<div class="top">
  <div>
    <h1>Duyệt sự cố IDS</h1>
    <div class="sub">Chọn một sự cố bên trái, đọc kết luận của AI và bằng chứng, rồi bấm <b>Xác nhận</b> hoặc <b>Bác bỏ</b>.</div>
  </div>
</div>
<div class="kpis">
  <div class="kpi"><div class="num">{n_wait}</div><div class="lbl">Chờ duyệt{wait_extra}</div></div>
  <div class="kpi{' hot' if n_urgent else ''}"><div class="num">{n_urgent}</div><div class="lbl">Mức cao chờ duyệt</div></div>
  <div class="kpi good"><div class="num">{n_ok}</div><div class="lbl">Đã xác nhận</div></div>
  <div class="kpi"><div class="num">{n_no}</div><div class="lbl">Đã bác bỏ</div></div>
</div>
<div class="progress-row">
  <span>Tiến độ: <b>{n_ok + n_no}/{n_total}</b> đã duyệt</span>
  <div class="bar" role="img" aria-label="Đã duyệt {n_ok + n_no} trên {n_total}">
    <span class="ok" style="width:{pct(n_ok):.2f}%"></span>
    <span class="no" style="width:{pct(n_no):.2f}%"></span>
  </div>
</div>
"""
)


REFRESH_SECONDS = 15

nav1, nav2 = st.columns([3, 2], vertical_alignment="center")
nav1.page_link("pages/1_Thong_ke.py", label="Xem trang Thống kê", icon=":material/bar_chart:")
auto_refresh = nav2.toggle(
    f"Tự làm mới mỗi {REFRESH_SECONDS} giây",
    value=True,
    key="auto_refresh",
    help="Tự tải lại khi pipeline nạp sự cố mới hoặc agent ghi kết quả mới vào CSDL.",
)


@st.fragment(run_every=REFRESH_SECONDS if auto_refresh else None)
def watch_db() -> None:
    """Chay ngam theo chu ky; chi tai lai ca trang khi CSDL thay doi."""
    fp = db_fingerprint()
    last = st.session_state.get("db_fp")
    st.session_state["db_fp"] = fp
    if last is not None and fp != last:
        st.rerun(scope="app")


watch_db()

# =========================
# 5. Chon su co dang xem
# =========================

valid_ids = set(int(x) for x in df["incident_id"])


def first_open_id() -> int | None:
    pend = df[df["status"] == "pending"]
    src = pend if not pend.empty else df
    return int(src.iloc[0]["incident_id"]) if not src.empty else None


if "selected" not in st.session_state:
    qp = st.query_params.get("id")
    st.session_state["selected"] = (
        int(qp) if qp and qp.isdigit() and int(qp) in valid_ids else first_open_id()
    )
elif st.session_state["selected"] not in valid_ids:
    st.session_state["selected"] = first_open_id()

selected = st.session_state["selected"]
if selected is not None:
    st.query_params["id"] = str(selected)  # de copy link chia se dung su co


def pick(incident_id: int) -> None:
    st.session_state["selected"] = incident_id
    st.session_state.get("new_ids", set()).discard(incident_id)


def next_pending_after(incident_id: int) -> int | None:
    """Su co cho duyet ke tiep trong hang doi (bo qua su co vua duyet)."""
    pend = df[(df["status"] == "pending") & (df["incident_id"] != incident_id)]
    return int(pend.iloc[0]["incident_id"]) if not pend.empty else None


left, right = st.columns([5, 9], gap="large")


# =========================
# 6. Hang doi (cot trai)
# =========================

with left:
    st.html('<div class="qhead">Hàng đợi sự cố</div><div class="qnote">Mức độ cao và việc chờ duyệt được xếp lên đầu.</div>')

    view_labels = {
        "Chờ duyệt": f"Chờ duyệt ({n_wait + n_unanalysed})",
        "Đã duyệt": f"Đã duyệt ({n_ok + n_no})",
        "Tất cả": f"Tất cả ({len(df)})",
    }
    view_mode = st.segmented_control(
        "Hiển thị",
        list(view_labels),
        format_func=view_labels.get,
        default="Chờ duyệt",
        key="view_mode",
        label_visibility="collapsed",
    ) or "Tất cả"

    search = st.text_input(
        "Tìm kiếm",
        placeholder="Tìm theo IP, loại tấn công hoặc mã #",
        key="search",
        label_visibility="collapsed",
    ).strip().lower().lstrip("#")

    present_sev = [s for s in SEVERITY_ORDER if s in set(df["severity"].dropna())]
    sev_filter = st.pills(
        "Mức độ",
        present_sev,
        format_func=lambda s: SEVERITY_VI[s],
        selection_mode="multi",
        key="sev_filter",
        label_visibility="collapsed",
    )

    queue = df
    if view_mode == "Chờ duyệt":
        queue = queue[(queue["status"] == "pending") | queue["analysis_id"].isna()]
    elif view_mode == "Đã duyệt":
        queue = queue[queue["status"].isin(["confirmed", "rejected"])]
    if sev_filter:
        queue = queue[queue["severity"].isin(sev_filter)]
    if search and not queue.empty:
        haystack = queue.apply(
            lambda r: " ".join([
                str(int(r["incident_id"])),
                str(r["src_ip"]),
                str(r["dst_ip"]),
                incident_title(r["attack_type"], r["context"]).lower(),
                str(r["attack_type"] or "").lower(),
            ]),
            axis=1,
        )
        queue = queue[haystack.str.contains(search, regex=False)]

    with st.container(height=640, border=False):
        if queue.empty:
            if view_mode == "Chờ duyệt" and not sev_filter and not search:
                msg = "<b>Không còn gì chờ duyệt.</b><br>Chọn “Đã duyệt” để xem lại các quyết định trước đó."
            else:
                msg = ("<b>Không có sự cố nào khớp bộ lọc.</b><br>"
                       "Xoá từ khoá tìm kiếm, bỏ bớt mức độ đã chọn hoặc chuyển sang “Tất cả”.")
            st.html(f'<div class="empty">{msg}</div>')

        for _, r in queue.iterrows():
            iid = int(r["incident_id"])
            sev = r["severity"] if isinstance(r["severity"], str) else "none"
            status = r["status"] if isinstance(r["status"], str) else None
            cls = ["qi"]
            if iid == selected:
                cls.append("sel")
            if status in ("confirmed", "rejected"):
                cls.append("done")
            if sev == "high" and status == "pending":
                cls.append("urgent")
            badge = (
                f'<span class="sev sev-{sev}">{SEVERITY_VI[sev]}</span>'
                if sev != "none" else '<span class="st-pill">Chờ AI phân tích</span>'
            )
            if status in ("confirmed", "rejected"):
                badge += f'<span class="st-pill {status}">{STATUS_VI[status]}</span>'
            if iid in new_ids:
                badge = '<span class="st-pill new">Mới</span>' + badge
            with st.container(key=f"row-{iid}"):
                st.html(
                    f"""
<div class="{' '.join(cls)}">
  <div class="edge sev-{sev}"></div>
  <div class="qtitle">{escape(incident_title(r['attack_type'], r['context']))} <span class="qid">#{iid}</span></div>
  <div class="qcount"><b>{int(r['alert_count'])}</b> cảnh báo</div>
  <div class="qmeta">
    <span class="mono">{escape(str(r['src_ip']))} → {escape(str(r['dst_ip']))}</span><br>
    <span class="qline">{badge}<span>{fmt_time(r['start_time'])}</span></span>
  </div>
</div>"""
                )
                st.button(
                    f"Xem sự cố {iid}",
                    key=f"pick-{iid}",
                    on_click=pick,
                    args=(iid,),
                    use_container_width=True,
                )


# =========================
# 7. Chi tiet su co (cot phai)
# =========================

with right:
    if selected is None:
        st.html(
            '<div class="empty"><b>Chưa có sự cố nào.</b><br>'
            'Nạp sự cố bằng <span class="mono">python app/load_incidents.py</span> '
            'sau khi chạy pipeline trên eve.json.</div>'
        )
        st.stop()

    row = df[df["incident_id"] == selected].iloc[0]
    iid = int(row["incident_id"])
    has_analysis = pd.notna(row["analysis_id"])
    sev = row["severity"] if has_analysis else None
    status = row["status"] if has_analysis else None
    ctx = parse_json(row["context"], {})
    ports = parse_json(row["dest_ports"], [])
    signatures = parse_json(row["signatures"], [])

    # ---- 7.1 Duong ket noi: ai -> ai, qua cong nao ----
    port_txt = ", ".join(str(p) for p in ports) if ports else "không rõ cổng"
    if len(ports) <= 5:
        wire_txt = f"cổng {port_txt}" if ports else port_txt
    else:
        wire_txt = f"{len(ports)} cổng"  # danh sach day du nam o phan bang chung
    top_bits = [f'<span class="mono">#{iid}</span>']
    if sev:
        top_bits.append(f'<span class="sev sev-{sev}">{SEVERITY_VI[sev]}</span>')
    if status:
        top_bits.append(f'<span class="st-pill {status}">{STATUS_VI[status]}</span>')

    facts = [
        f"<span><b>{int(row['alert_count'])}</b> cảnh báo</span>",
        f"<span>trong <b>{fmt_duration(row['start_time'], row['end_time']) or '—'}</b></span>",
        f"<span>từ {fmt_time(row['start_time'])} đến {fmt_time(row['end_time'], with_date=False)}</span>",
    ]
    actions = ctx.get("actions") or {}
    if actions:
        allowed = int(actions.get("allowed", 0))
        blocked = int(actions.get("blocked", 0))
        if allowed and not blocked:
            facts.append('<span class="warn">IPS không chặn gói nào</span>')
        elif blocked:
            facts.append(f"<span>IPS đã chặn <b>{blocked}</b>, cho qua <b>{allowed}</b></span>")

    title = incident_title(row["attack_type"], row["context"])

    verdict_html = ""
    if has_analysis:
        tid = row["attack_technique"]
        mitre_line = ""
        if isinstance(tid, str) and tid:
            info = technique_info(tid)
            if info:
                mitre_line = (
                    f'<div class="mitre">MITRE ATT&amp;CK: <a href="{escape(technique_url(tid))}" target="_blank" rel="noopener">'
                    f'<span class="mono">{escape(tid)}</span> {escape(info["name"])}</a>, chiến thuật {escape(info["tactic"])}</div>'
                )
            else:
                mitre_line = (
                    f'<div class="mitre warn">Mã {escape(tid)} không có trong bảng tra cứu MITRE của dự án. '
                    "Hãy kiểm tra lại trước khi xác nhận.</div>"
                )
        model = escape(row["model"] or "không rõ model")
        ms_txt = f", xử lý {int(row['processing_ms'])} ms" if pd.notna(row["processing_ms"]) else ""
        verdict_html = f"""
<div class="verdict">
  <div class="who">Kết luận của AI ({model}, lúc {fmt_time(row['created_at'])}{ms_txt})</div>
  <div class="what">{escape(attack_label(row['attack_type']))}, mức độ {SEVERITY_VI.get(sev, sev).lower()}</div>
  <p>{escape(row['explanation'] or 'AI không kèm giải thích.')}</p>
  {mitre_line}
</div>"""
    else:
        verdict_html = (
            '<div class="verdict"><div class="what">AI chưa phân tích sự cố này.</div>'
            "<p>Chạy agent cho sự cố này rồi nạp kết quả bằng "
            '<span class="mono">python app/load_analyses.py</span>. '
            "Trong lúc chờ, bạn vẫn có thể xem bằng chứng bên dưới.</p></div>"
        )

    st.html(
        f"""
<div class="case">
  <div class="case-top">{' '.join(top_bits)}</div>
  <h2>{escape(title)}</h2>
  <div class="flow">
    <div class="end"><div class="ip">{escape(str(row['src_ip']))}</div><div class="role">Nguồn tấn công</div></div>
    <div class="wire" title="{escape(port_txt)}"><span class="ports">{escape(wire_txt)}</span></div>
    <div class="end dst"><div class="ip">{escape(str(row['dst_ip']))}</div><div class="role">Máy bị nhắm tới</div></div>
  </div>
  <div class="facts">{''.join(facts)}</div>
  {verdict_html}
</div>"""
    )

    # ---- 7.2 Quyet dinh cua nguoi van hanh ----
    if has_analysis:
        analysis_id = int(row["analysis_id"])

        def decide(new_status: str) -> None:
            set_status(analysis_id, new_status)
            msg = {
                "confirmed": f"Đã xác nhận sự cố #{iid}",
                "rejected": f"Đã bác bỏ kết luận cho sự cố #{iid}",
                "pending": f"Đã đưa sự cố #{iid} về chờ duyệt",
            }[new_status]
            nxt = next_pending_after(iid) if new_status != "pending" else iid
            if nxt is not None and nxt != iid:
                msg += f". Chuyển sang #{nxt}."
                st.session_state["selected"] = nxt
            st.session_state["flash"] = msg

        if status == "pending":
            with st.container(key="panel-decide"):
                st.html(
                    '<div class="sect">Quyết định của bạn</div>'
                    '<div class="decide-help">'
                    "<div><b>Xác nhận</b> nếu bằng chứng bên dưới khớp với kết luận của AI: "
                    "đây là tấn công thật và cần xử lý.</div>"
                    "<div><b>Bác bỏ</b> nếu là báo động giả hoặc AI nhận diện sai loại tấn công.</div>"
                    "</div>"
                )
                b1, b2 = st.columns(2)
                b1.button(
                    "✓ Xác nhận kết luận",
                    key="act-confirm",
                    on_click=decide,
                    args=("confirmed",),
                    use_container_width=True,
                )
                b2.button(
                    "✕ Bác bỏ",
                    key="act-reject",
                    on_click=decide,
                    args=("rejected",),
                    use_container_width=True,
                )
        else:
            reviewed = fmt_time(row["reviewed_at"]) if isinstance(row["reviewed_at"], str) else "không rõ thời điểm"
            with st.container(key="panel-reviewed"):
                c1, c2 = st.columns([5, 2], vertical_alignment="center")
                c1.html(
                    f'<span class="st-pill {status}">{STATUS_VI[status]}</span> '
                    f'<span class="reviewed">lúc {reviewed}.</span>'
                )
                c2.button(
                    "Đưa về chờ duyệt",
                    key="act-undo",
                    on_click=decide,
                    args=("pending",),
                    use_container_width=True,
                )

    # ---- 7.3 Bang chung ----
    counts = ctx.get("signature_counts") or {}
    sig_html = []
    if counts:
        top = max(counts.values()) or 1
        for name, n in sorted(counts.items(), key=lambda kv: -kv[1]):
            sig_html.append(
                f'<div class="sig"><div class="name">{escape(str(name))}</div>'
                f'<div class="row"><div class="track"><div class="fill" style="width:{100 * n / top:.1f}%"></div></div>'
                f'<span class="n">{int(n)}</span></div></div>'
            )
    else:
        for name in signatures:
            sig_html.append(f'<div class="sig"><div class="name">{escape(str(name))}</div></div>')

    kv = []
    if ports:
        kv.append(("Cổng đích", '<div class="chips">' + "".join(f'<span class="chip">{escape(str(p))}</span>' for p in ports) + "</div>"))
    if ctx.get("categories"):
        kv.append(("Phân loại", escape(", ".join(map(str, ctx["categories"])))))
    protos = list(ctx.get("protocols") or []) + list(ctx.get("app_protos") or [])
    if protos:
        kv.append(("Giao thức", escape(", ".join(map(str, protos)))))
    if ctx.get("distinct_src_ports"):
        kv.append(("Cổng nguồn khác nhau", f'<span class="mono">{int(ctx["distinct_src_ports"])}</span>'))
    for key, label in (("http_hostnames", "Host HTTP"), ("http_urls", "URL"), ("http_user_agents", "User-Agent")):
        vals = ctx.get(key) or []
        if vals:
            kv.append((label, "<br>".join(f'<span class="mono">{escape(str(v))}</span>' for v in vals[:8])))
    kv_html = "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in kv)

    with st.container(key="panel-evidence"):
        st.html(
            '<div class="sect">Bằng chứng từ Suricata</div>'
            '<div class="sect-note">Các luật Suricata đã kích hoạt, xếp theo số lần.</div>'
            + "".join(sig_html)
            + (f'<dl class="kv">{kv_html}</dl>' if kv_html else "")
        )
        if ctx:
            with st.expander("Xem dữ liệu gốc gửi cho agent (JSON)"):
                st.json(ctx)

        raw_alerts = load_alerts_for(iid)
        with st.expander(f"Cảnh báo gốc từ eve.json ({len(raw_alerts)})", expanded=False):
            if raw_alerts.empty:
                st.html(
                    '<p class="qnote">Chưa nạp cảnh báo gốc cho sự cố này. Chạy '
                    '<span class="mono">python app/load_alerts.py đường/dẫn/eve.json</span> '
                    "sau khi đã nạp sự cố.</p>"
                )
            else:
                view = raw_alerts.assign(
                    ts=raw_alerts["ts"].map(lambda v: fmt_time(v)),
                    src=raw_alerts["src_ip"] + ":" + raw_alerts["src_port"].map(lambda p: "" if pd.isna(p) else str(int(p))),
                    dst=raw_alerts["dest_ip"] + ":" + raw_alerts["dest_port"].map(lambda p: "" if pd.isna(p) else str(int(p))),
                )[["ts", "signature", "signature_id", "severity", "proto", "src", "dst"]]
                st.dataframe(
                    view,
                    hide_index=True,
                    width="stretch",
                    height=min(38 + 35 * len(view), 360),
                    column_config={
                        "ts": "Thời điểm",
                        "signature": st.column_config.TextColumn("Luật Suricata", width="large"),
                        "signature_id": st.column_config.NumberColumn("SID", format="%d"),
                        "severity": st.column_config.NumberColumn("Mức Suricata", help="1 = nghiêm trọng nhất", format="%d"),
                        "proto": "Giao thức",
                        "src": "Nguồn",
                        "dst": "Đích",
                    },
                )

    # ---- 7.4 Bien phap xu ly ----
    if has_analysis:
        mit_ids = parse_json(row["mitigation_ids"], [])
        with st.container(key="panel-mitigation"):
            head = (
                '<div class="sect">Việc cần làm nếu xác nhận</div>'
                '<div class="sect-note">Biện pháp AI đề xuất theo MITRE ATT&amp;CK.</div>'
            )
            if isinstance(row["mitigation"], str) and row["mitigation"].strip():
                head += f'<p class="mit-text">{escape(row["mitigation"])}</p>'
            if mit_ids:
                items = []
                for mid in mit_ids:
                    m = mitigation_info(mid)
                    if m:
                        items.append(
                            f'<li><a href="{escape(mitigation_url(mid))}" target="_blank" rel="noopener">{escape(m["name"])}</a> '
                            f'<span class="id">{escape(mid)}</span><br>{escape(m.get("vi", ""))}</li>'
                        )
                    else:
                        items.append(f'<li><span class="mono">{escape(mid)}</span>: không có trong bảng tra cứu MITRE của dự án.</li>')
                st.html(head + f'<ol class="mit">{"".join(items)}</ol>')
            else:
                st.html(head + '<p class="qnote">AI chưa đề xuất biện pháp nào cho sự cố này.</p>')
